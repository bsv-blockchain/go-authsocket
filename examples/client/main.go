// Package main connects to the example AuthSocket server, sends a few signed
// "ping" events and prints the signed "pong" replies.
//
//	go run ./examples/server
//	go run ./examples/client -server-key <the identity key the server logs>
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/bsv-blockchain/go-authsocket"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:8080", "server URL")
	serverKey := flag.String("server-key", "", "pin the server's identity key (hex); optional")
	count := flag.Int("count", 3, "pings to send")

	flag.Parse()

	if err := run(*url, *serverKey, *count); err != nil {
		log.Fatal(err)
	}
}

func run(url, serverKeyHex string, count int) error {
	key, err := ec.NewPrivateKey()
	if err != nil {
		return err
	}

	c, err := newClient(url, serverKeyHex, key)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	pongs := make(chan json.RawMessage, count)

	if err = c.On("pong", func(data json.RawMessage) { pongs <- data }); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	if err = c.Connect(ctx); err != nil {
		return err
	}

	log.Printf("authenticated as %s", key.PubKey().ToDERHex())
	log.Printf("server is %s", c.ServerIdentityKey().ToDERHex())

	return ping(ctx, c, pongs, count)
}

// newClient returns a client that signs with key, pinning the server's
// identity when serverKeyHex is set.
func newClient(url, serverKeyHex string, key *ec.PrivateKey) (*authsocket.Client, error) {
	w, err := wallet.NewCompletedProtoWallet(key)
	if err != nil {
		return nil, err
	}

	opts := authsocket.ClientOptions{
		Wallet: w,
		OnError: func(err error, ec authsocket.ErrorContext) {
			log.Printf("connection dropped (%s): %v", ec.Phase, err)
		},
	}

	if serverKeyHex != "" {
		if opts.ExpectedServerIdentityKey, err = ec.PublicKeyFromString(serverKeyHex); err != nil {
			return nil, err
		}
	}

	return authsocket.NewClient(url, opts)
}

// ping sends count pings and logs each pong.
func ping(ctx context.Context, c *authsocket.Client, pongs <-chan json.RawMessage, count int) error {
	for i := 1; i <= count; i++ {
		if err := c.Emit(ctx, "ping", map[string]int{"n": i}); err != nil {
			return err
		}

		select {
		case data := <-pongs:
			log.Printf("pong: %s", data)
		case <-ctx.Done():
			return ctx.Err()
		}

		time.Sleep(500 * time.Millisecond)
	}

	return nil
}
