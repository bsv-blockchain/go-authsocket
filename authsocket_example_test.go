package authsocket_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/bsv-blockchain/go-authsocket"
)

// ExampleNewServer runs a server and a client in one process: the client
// pins the server's identity, both sides authenticate, and a signed "ping"
// comes back as a signed "pong".
func ExampleNewServer() {
	serverKey, _ := ec.NewPrivateKey()
	serverWallet, _ := wallet.NewCompletedProtoWallet(serverKey)

	srv, err := authsocket.NewServer(authsocket.ServerOptions{Wallet: serverWallet})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = srv.Close() }()

	srv.OnConnection(func(s *authsocket.Socket) {
		_ = s.On("ping", func(data json.RawMessage) {
			_ = s.Emit(context.Background(), "pong", data)
		})
	})

	mux := http.NewServeMux()
	mux.Handle(srv.Path(), srv.Handler())

	ts := httptest.NewServer(mux)
	defer ts.Close()

	clientKey, _ := ec.NewPrivateKey()
	clientWallet, _ := wallet.NewCompletedProtoWallet(clientKey)

	c, err := authsocket.NewClient(ts.URL, authsocket.ClientOptions{
		Wallet:                    clientWallet,
		ExpectedServerIdentityKey: serverKey.PubKey(),
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = c.Close() }()

	pongs := make(chan json.RawMessage, 1)
	_ = c.On("pong", func(data json.RawMessage) { pongs <- data })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err = c.Connect(ctx); err != nil {
		fmt.Println(err)
		return
	}

	if err = c.Emit(ctx, "ping", map[string]int{"n": 1}); err != nil {
		fmt.Println(err)
		return
	}

	select {
	case data := <-pongs:
		fmt.Println("pong:", string(data))
	case <-ctx.Done():
		fmt.Println("no pong")
	}
	// Output: pong: {"n":1}
}

// ExampleNewClient connects to a remote server. It is not run: it needs a
// server and a wallet of your own.
func ExampleNewClient() {
	var w wallet.Interface // your wallet

	c, err := authsocket.NewClient("https://example.com", authsocket.ClientOptions{Wallet: w})
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = c.Close() }()

	_ = c.On("news", func(data json.RawMessage) {
		fmt.Println("news:", string(data))
	})
	c.OnDisconnect(func(reason string) {
		fmt.Println("disconnected:", reason) // call Connect again to reconnect
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err = c.Connect(ctx); err != nil {
		fmt.Println(err)
		return
	}

	_ = c.Emit(ctx, "subscribe", "bsv")
}

// ExampleBytes shows byte data in the number-array form TypeScript's
// Uint8Array takes on the wire.
func ExampleBytes() {
	b, err := json.Marshal(map[string]any{"plain": []byte{0, 255}, "bytes": authsocket.Bytes{0, 255}})
	if err != nil {
		fmt.Println(err)
		return
	}

	fmt.Println(string(b))
	// Output: {"bytes":[0,255],"plain":"AP8="}
}
