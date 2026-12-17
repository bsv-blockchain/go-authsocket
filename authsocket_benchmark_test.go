package authsocket

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// These benchmarks are in package authsocket: the envelope codec they
// measure is unexported.

// benchData is a typical small event: a MessageBox-style message.
func benchData() map[string]any {
	return map[string]any{
		"sender":    "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
		"messageId": "8f14e45fceea167a5a36dedd4bea2543",
		"body":      strings.Repeat("hello world ", 20),
		"bytes":     Bytes(make([]byte, 64)),
	}
}

func BenchmarkEncodeEnvelope(b *testing.B) {
	data := benchData()

	b.ReportAllocs()

	for b.Loop() {
		if _, err := encodeEnvelope("sendMessage", data, DefaultMaxEventPayloadBytes); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeEnvelope(b *testing.B) {
	payload, err := encodeEnvelope("sendMessage", benchData(), DefaultMaxEventPayloadBytes)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))

	for b.Loop() {
		if _, err = decodeEnvelope(payload, DefaultMaxEventPayloadBytes); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBytesMarshalJSON(b *testing.B) {
	data := Bytes(make([]byte, 1024))

	b.ReportAllocs()
	b.SetBytes(int64(len(data)))

	for b.Loop() {
		if _, err := data.MarshalJSON(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBytesUnmarshalJSON(b *testing.B) {
	encoded, err := Bytes(make([]byte, 1024)).MarshalJSON()
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()

	for b.Loop() {
		var out Bytes
		if err = out.UnmarshalJSON(encoded); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkEmitRoundTrip measures one signed ping from a Client and the
// signed pong back from a Server, over a local WebSocket: two signatures,
// two verifications, and the envelope work on each side.
func BenchmarkEmitRoundTrip(b *testing.B) {
	srv, err := NewServer(ServerOptions{Wallet: benchWallet(b)})
	if err != nil {
		b.Fatal(err)
	}

	srv.OnConnection(func(s *Socket) {
		_ = s.On("ping", func(data json.RawMessage) { _ = s.Emit(context.Background(), "pong", data) })
	})

	mux := http.NewServeMux()
	mux.Handle(srv.Path(), srv.Handler())

	ts := httptest.NewServer(mux)

	b.Cleanup(func() {
		_ = srv.Close()
		ts.Close()
	})

	c, err := NewClient(ts.URL, ClientOptions{Wallet: benchWallet(b)})
	if err != nil {
		b.Fatal(err)
	}

	b.Cleanup(func() { _ = c.Close() })

	pongs := make(chan struct{}, 1)

	if err = c.On("pong", func(json.RawMessage) { pongs <- struct{}{} }); err != nil {
		b.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	b.Cleanup(cancel)

	if err = c.Connect(ctx); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()

	for b.Loop() {
		if err = c.Emit(ctx, "ping", 1); err != nil {
			b.Fatal(err)
		}

		select {
		case <-pongs:
		case <-ctx.Done():
			b.Fatal("no pong")
		}
	}
}

func benchWallet(b *testing.B) wallet.Interface {
	b.Helper()

	k, err := ec.NewPrivateKey()
	if err != nil {
		b.Fatal(err)
	}

	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		b.Fatal(err)
	}

	return w
}
