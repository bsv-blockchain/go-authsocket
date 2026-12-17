// Package main runs an AuthSocket server that answers each signed "ping"
// with a signed "pong".
//
//	go run ./examples/server
//	go run ./examples/client -server-key <the identity key the server logs>
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/bsv-blockchain/go-authsocket"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "address to listen on")
	keyHex := flag.String("key", "", "server private key in hex (default: a new random key)")

	flag.Parse()

	if err := run(*addr, *keyHex); err != nil {
		log.Fatal(err)
	}
}

func run(addr, keyHex string) error {
	key, err := loadKey(keyHex)
	if err != nil {
		return err
	}

	w, err := wallet.NewCompletedProtoWallet(key)
	if err != nil {
		return err
	}

	srv, err := authsocket.NewServer(authsocket.ServerOptions{
		Wallet: w,
		OnError: func(err error, ec authsocket.ErrorContext) {
			log.Printf("dropped %s (%s): %v", ec.SocketID, ec.Phase, err)
		},
	})
	if err != nil {
		return err
	}

	srv.OnConnection(func(s *authsocket.Socket) {
		log.Printf("connected: %s", s.ID())

		_ = s.On("ping", func(data json.RawMessage) {
			log.Printf("ping from %s: %s", s.IdentityKey().ToDERHex(), data)

			reply := map[string]any{"echo": data, "at": time.Now().UTC().Format(time.RFC3339)}
			if emitErr := s.Emit(context.Background(), "pong", reply); emitErr != nil {
				log.Printf("pong to %s: %v", s.ID(), emitErr)
			}
		})

		s.OnDisconnect(func(reason string) { log.Printf("disconnected: %s (%s)", s.ID(), reason) })
	})

	mux := http.NewServeMux()
	mux.Handle(srv.Path(), srv.Handler())

	httpServer := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	go func() {
		<-ctx.Done()

		_ = srv.Close()

		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()

		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("server identity key: %s", key.PubKey().ToDERHex())
	log.Printf("listening on http://%s%s", addr, srv.Path())

	if err = httpServer.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}

// loadKey parses keyHex, or makes a new key when it is empty.
func loadKey(keyHex string) (*ec.PrivateKey, error) {
	if keyHex == "" {
		return ec.NewPrivateKey()
	}

	return ec.PrivateKeyFromHex(keyHex)
}
