package authsocket_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	"github.com/bsv-blockchain/go-sdk/auth/utils"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zishang520/socket.io/servers/socket/v3"

	"github.com/bsv-blockchain/go-authsocket"
)

// TestNewClientURL applies the URL rules of validateSocketUrl in
// @bsv/authsocket-client.
func TestNewClientURL(t *testing.T) {
	t.Parallel()

	w, _ := newWallet(t)

	for _, tc := range []struct {
		name    string
		url     string
		wantErr error
	}{
		{"https", "https://example.com", nil},
		{"wss with path and query", "wss://example.com/ns?x=1", nil},
		{"http on localhost", "http://localhost:3000", nil},
		{"http on upper-case localhost", "http://LOCALHOST:3000", nil},
		{"ws on 127.0.0.1", "ws://127.0.0.1:3000", nil},
		{"http on [::1]", "http://[::1]:3000", nil},
		{"http on a public host", "http://example.com", authsocket.ErrInsecureURL},
		{"http on another loopback address", "http://127.0.0.2", authsocket.ErrInsecureURL},
		{"http on a localhost subdomain", "http://app.localhost", authsocket.ErrInsecureURL},
		{"unsupported scheme", "ftp://example.com", authsocket.ErrInsecureURL},
		{"empty", "", authsocket.ErrInvalidURL},
		{"too long", "https://example.com/" + strings.Repeat("a", 2048), authsocket.ErrInvalidURL},
		{"relative", "/socket.io", authsocket.ErrInvalidURL},
		{"no host", "https:example.com", authsocket.ErrInvalidURL},
		{"unparsable", "https://exa mple.com/%zz", authsocket.ErrInvalidURL},
		{"credentials", "https://user:pass@example.com", authsocket.ErrInvalidURL},
		{"fragment", "https://example.com/#frag", authsocket.ErrInvalidURL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c, err := authsocket.NewClient(tc.url, authsocket.ClientOptions{Wallet: w})
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, c)

				return
			}

			require.NoError(t, err)
			assert.NotNil(t, c)
		})
	}
}

func TestNewClientOptions(t *testing.T) {
	t.Parallel()

	w, _ := newWallet(t)

	for _, tc := range []struct {
		name    string
		opts    authsocket.ClientOptions
		wantErr error
	}{
		{"defaults", authsocket.ClientOptions{Wallet: w}, nil},
		{"missing wallet", authsocket.ClientOptions{}, authsocket.ErrWalletRequired},
		{"negative payload", authsocket.ClientOptions{Wallet: w, MaxEventPayloadBytes: -1}, authsocket.ErrInvalidOptions},
		{"negative timeout", authsocket.ClientOptions{Wallet: w, ConnectTimeout: -time.Second}, authsocket.ErrInvalidOptions},
		{"relative path", authsocket.ClientOptions{Wallet: w, Path: "socket.io"}, authsocket.ErrInvalidOptions},
		{
			"TLS verification disabled",
			authsocket.ClientOptions{Wallet: w, TLSConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // the client must refuse it
			authsocket.ErrInsecureURL,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := authsocket.NewClient("https://example.com", tc.opts)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestClientBeforeConnect(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, "https://example.com", authsocket.ClientOptions{})

	require.ErrorIs(t, c.Emit(testCtx(t), "ping", nil), authsocket.ErrNotConnected)
	assert.False(t, c.Connected())
	assert.Empty(t, c.ID())
	assert.Nil(t, c.ServerIdentityKey())
}

func TestClientOnRejectsUnusableHandlers(t *testing.T) {
	t.Parallel()

	c := newTestClient(t, "https://example.com", authsocket.ClientOptions{})

	require.ErrorIs(t, c.On("pong", nil), authsocket.ErrNilHandler)
	require.ErrorIs(t, c.On("connect", func(json.RawMessage) {}), authsocket.ErrInvalidEventName)
	require.ErrorIs(t, c.On("a\u202eb", func(json.RawMessage) {}), authsocket.ErrInvalidEventName)
	require.NoError(t, c.On("pong", func(json.RawMessage) {}))
}

func TestClientAfterClose(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, authsocket.ServerOptions{}, nil)
	c := newTestClient(t, srv.url, authsocket.ClientOptions{})
	connect(t, c)

	require.NoError(t, c.Close())
	require.NoError(t, c.Close(), "Close is idempotent")
	require.ErrorIs(t, c.Connect(testCtx(t)), authsocket.ErrClosed)
	require.ErrorIs(t, c.Emit(testCtx(t), "ping", nil), authsocket.ErrClosed)
	assert.False(t, c.Connected())
}

func TestClientEmitRejectsInvalidEvent(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, authsocket.ServerOptions{}, nil)
	c := newTestClient(t, srv.url, authsocket.ClientOptions{MaxEventPayloadBytes: 64})
	connect(t, c)

	require.ErrorIs(t, c.Emit(testCtx(t), "disconnect", nil), authsocket.ErrInvalidEventName)
	require.ErrorIs(t, c.Emit(testCtx(t), "ping", strings.Repeat("x", 64)), authsocket.ErrPayloadTooLarge)
	require.ErrorIs(t, c.Emit(testCtx(t), "ping", map[string]any{"constructor": 1}), authsocket.ErrInvalidEnvelope)
	require.ErrorIs(t, c.Emit(testCtx(t), "ping", make(chan int)), authsocket.ErrInvalidEnvelope)
	assert.True(t, c.Connected(), "a refused Emit leaves the connection open")
}

func TestClientConnectFailures(t *testing.T) {
	t.Parallel()

	t.Run("nothing listening", func(t *testing.T) {
		t.Parallel()

		l, err := (&net.ListenConfig{}).Listen(testCtx(t), "tcp", "127.0.0.1:0")
		require.NoError(t, err)

		url := "http://" + l.Addr().String()
		require.NoError(t, l.Close())

		c := newTestClient(t, url, authsocket.ClientOptions{})
		require.ErrorIs(t, c.Connect(testCtx(t)), authsocket.ErrConnectFailed)
		assert.False(t, c.Connected())
	})

	t.Run("not a Socket.IO server", func(t *testing.T) {
		t.Parallel()

		ts := httptest.NewServer(http.NotFoundHandler())
		t.Cleanup(ts.Close)

		c := newTestClient(t, ts.URL, authsocket.ClientOptions{})
		require.ErrorIs(t, c.Connect(testCtx(t)), authsocket.ErrConnectFailed)
	})

	t.Run("unknown namespace", func(t *testing.T) {
		t.Parallel()

		srv := newTestServer(t, authsocket.ServerOptions{}, nil)
		c := newTestClient(t, srv.url+"/admin", authsocket.ClientOptions{})
		require.ErrorIs(t, c.Connect(testCtx(t)), authsocket.ErrConnectFailed)
	})

	t.Run("server never answers", func(t *testing.T) {
		t.Parallel()

		// Accepts the WebSocket upgrade request and never replies.
		hang := make(chan struct{})
		ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hang }))

		t.Cleanup(func() {
			close(hang)
			ts.Close()
		})

		c := newTestClient(t, ts.URL, authsocket.ClientOptions{ConnectTimeout: 200 * time.Millisecond})
		start := time.Now()

		require.ErrorIs(t, c.Connect(context.Background()), authsocket.ErrConnectTimeout)
		assert.Less(t, time.Since(start), waitFor)
	})

	t.Run("caller cancels", func(t *testing.T) {
		t.Parallel()

		hang := make(chan struct{})
		ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hang }))

		t.Cleanup(func() {
			close(hang)
			ts.Close()
		})

		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)

		c := newTestClient(t, ts.URL, authsocket.ClientOptions{})
		err := c.Connect(ctx)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, authsocket.ErrConnectFailed)
	})

	t.Run("server has no requested certificates", func(t *testing.T) {
		t.Parallel()

		srv := newTestServer(t, authsocket.ServerOptions{}, nil)
		_, certifierKey := newWallet(t)

		c := newTestClient(t, srv.url, authsocket.ClientOptions{RequestedCertificates: &utils.RequestedCertificateSet{
			Certifiers:       []*ec.PublicKey{certifierKey},
			CertificateTypes: utils.RequestedCertificateTypeIDAndFieldList{wallet.CertificateType{1}: {"name"}},
		}})

		start := time.Now()

		require.ErrorIs(t, c.Connect(testCtx(t)), authsocket.ErrConnectFailed)
		assert.Less(t, time.Since(start), waitFor/2, "fails at the handshake, not the timeout")
		assert.False(t, c.Connected())
	})
}

func TestClientOverTLS(t *testing.T) {
	t.Parallel()

	serverWallet, serverKey := newWallet(t)

	srv, err := authsocket.NewServer(authsocket.ServerOptions{Wallet: serverWallet})
	require.NoError(t, err)
	srv.OnConnection(echo)

	mux := http.NewServeMux()
	mux.Handle(srv.Path(), srv.Handler())

	ts := httptest.NewTLSServer(mux)

	t.Cleanup(func() {
		_ = srv.Close()
		ts.Close()
	})

	tlsConfig := ts.Client().Transport.(*http.Transport).TLSClientConfig
	c := newTestClient(t, ts.URL, authsocket.ClientOptions{TLSConfig: tlsConfig, ExpectedServerIdentityKey: serverKey})

	h, pongs := collect()
	require.NoError(t, c.On("pong", h))
	connect(t, c)

	require.NoError(t, c.Emit(testCtx(t), "ping", "over TLS"))
	assert.JSONEq(t, `"over TLS"`, string(receive(t, pongs)))
}

func TestClientHandlerPanicDropsConnection(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) {
		_ = s.On("hello", func(json.RawMessage) { _ = s.Emit(context.Background(), "boom", nil) })
	})

	onError, clientErrors := errorSink()
	c := newTestClient(t, srv.url, authsocket.ClientOptions{OnError: onError})
	require.NoError(t, c.On("boom", func(json.RawMessage) { panic("boom") }))

	onClient, clientReasons := reasons()
	c.OnDisconnect(onClient)
	c.OnDisconnect(func(string) { panic("disconnect handler") })
	connect(t, c)
	id := c.ID()

	require.NoError(t, c.Emit(testCtx(t), "hello", nil))

	failure := receive(t, clientErrors)
	require.ErrorIs(t, failure.err, authsocket.ErrHandlerPanic)
	assert.Equal(t, authsocket.ErrorContext{Phase: authsocket.PhaseApplication, SocketID: id, EventName: "boom"}, failure.ec)
	assert.Equal(t, "io client disconnect", receive(t, clientReasons))

	// The panicking disconnect handler is recovered and reported too.
	failure = receive(t, clientErrors)
	require.ErrorIs(t, failure.err, authsocket.ErrHandlerPanic)
	assert.Equal(t, "disconnect", failure.ec.EventName)
}

func TestServerHandlerPanicsAreContained(t *testing.T) {
	t.Parallel()

	t.Run("in OnConnection", func(t *testing.T) {
		t.Parallel()

		srv := newTestServer(t, authsocket.ServerOptions{}, func(*authsocket.Socket) { panic("setup") })
		c := newTestClient(t, srv.url, authsocket.ClientOptions{})

		_ = c.Connect(testCtx(t))

		failure := srv.expectError(t)
		require.ErrorIs(t, failure.err, authsocket.ErrHandlerPanic)
		assert.Equal(t, authsocket.PhaseApplication, failure.ec.Phase)
	})

	t.Run("in OnDisconnect", func(t *testing.T) {
		t.Parallel()

		srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) {
			s.OnDisconnect(func(string) { panic("teardown") })
		})
		c := newTestClient(t, srv.url, authsocket.ClientOptions{})
		connect(t, c)
		require.NoError(t, c.Close())

		failure := srv.expectError(t)
		require.ErrorIs(t, failure.err, authsocket.ErrHandlerPanic)
		assert.Equal(t, "disconnect", failure.ec.EventName)
	})
}

// TestClientDropsHostileServers connects a Client to a raw server whose Peer
// sends what a well-behaved Server never would. Each drops the connection
// and reports the reason to OnError.
func TestClientDropsHostileServers(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		act       func(t *testing.T, conn *rawServerConn, clientKey *ec.PublicKey)
		wantErr   error
		wantPhase authsocket.ErrorPhase
	}{
		{
			name: "invalid envelope",
			act: func(t *testing.T, conn *rawServerConn, clientKey *ec.PublicKey) {
				conn.send(t, clientKey, `{"eventName":"news","extra":true}`)
			},
			wantErr:   authsocket.ErrInvalidEnvelope,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name: "payload over the client's limit",
			act: func(t *testing.T, conn *rawServerConn, clientKey *ec.PublicKey) {
				conn.send(t, clientKey, `{"eventName":"news","data":"`+strings.Repeat("x", 256)+`"}`)
			},
			wantErr:   authsocket.ErrPayloadTooLarge,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name: "malformed authMessage",
			act: func(t *testing.T, conn *rawServerConn, _ *ec.PublicKey) {
				require.NoError(t, conn.sock.Emit(authsocket.AuthMessageEvent, []any{1, 2}))
			},
			wantErr:   authsocket.ErrInvalidAuthMessage,
			wantPhase: authsocket.PhaseAuthentication,
		},
		{
			name: "identity changes mid-connection",
			act: func(t *testing.T, conn *rawServerConn, clientKey *ec.PublicKey) {
				// A second identity on the same connection handshakes with the
				// client, then signs an event under its own session.
				w, _ := newWallet(t)
				second := conn.attachPeer(w)
				_ = second.peer.ToPeer(testCtx(t), []byte(`{"eventName":"news"}`), clientKey, int(waitFor.Milliseconds()))
			},
			wantErr:   authsocket.ErrIdentityChanged,
			wantPhase: authsocket.PhaseApplication,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rs := newRawServer(t)
			onError, clientErrors := errorSink()
			c := newTestClient(t, rs.url, authsocket.ClientOptions{OnError: onError, MaxEventPayloadBytes: 128})
			onClient, clientReasons := reasons()
			c.OnDisconnect(onClient)
			connect(t, c)

			conn := receive(t, rs.conns)
			require.NoError(t, c.Emit(testCtx(t), "hello", nil))
			clientKey := receive(t, conn.senders)

			tc.act(t, conn, clientKey)

			failure := receive(t, clientErrors)
			require.ErrorIs(t, failure.err, tc.wantErr)
			assert.Equal(t, tc.wantPhase, failure.ec.Phase)
			assert.NotEmpty(t, receive(t, clientReasons))
			assert.False(t, c.Connected())
		})
	}
}

// TestClientRejectsServerOutsidePin checks a server whose handshake is not
// signed by the pinned identity, whatever the server claims.
func TestClientRejectsServerOutsidePin(t *testing.T) {
	t.Parallel()

	rs := newRawServer(t)
	_, other := newWallet(t)

	c := newTestClient(t, rs.url, authsocket.ClientOptions{ExpectedServerIdentityKey: other})
	require.ErrorIs(t, c.Connect(testCtx(t)), authsocket.ErrServerIdentityMismatch)

	c = newTestClient(t, rs.url, authsocket.ClientOptions{ExpectedServerIdentityKey: rs.key})
	connect(t, c)
}

// rawServer is a zishang520 server whose connections each run a hand-built
// BRC-103 Peer, so a test can make it send anything.
type rawServer struct {
	url   string
	key   *ec.PublicKey
	conns chan *rawServerConn
}

// rawServerConn is one connection to a rawServer.
type rawServerConn struct {
	sock    *socket.Socket
	tr      *authsocket.Transport
	peer    *auth.Peer
	senders chan *ec.PublicKey
}

func newRawServer(t testing.TB) *rawServer {
	t.Helper()

	var w wallet.Interface

	rs := &rawServer{conns: make(chan *rawServerConn, 4)}
	w, rs.key = newWallet(t)

	io := socket.NewServer(nil, nil)
	_ = io.On("connection", func(args ...any) {
		sock, _ := args[0].(*socket.Socket)

		conn := (&rawServerConn{sock: sock}).attachPeer(w)
		rs.conns <- conn
	})

	mux := http.NewServeMux()
	mux.Handle(authsocket.DefaultPath, io.ServeHandler(nil))

	ts := httptest.NewServer(mux)
	rs.url = ts.URL

	t.Cleanup(func() {
		io.Close(nil)
		ts.Close()
	})

	return rs
}

// attachPeer starts a Peer that signs with w over the connection's socket.
func (c *rawServerConn) attachPeer(w wallet.Interface) *rawServerConn {
	p := &rawServerConn{sock: c.sock, senders: make(chan *ec.PublicKey, 4)}
	p.tr = authsocket.NewTransport(c.sock.Emit, func(error) {})
	_ = c.sock.On(authsocket.AuthMessageEvent, p.tr.Receive)

	p.peer = auth.NewPeer(&auth.PeerOptions{Wallet: w, Transport: p.tr, Logger: discard()})
	p.peer.ListenForGeneralMessages(func(_ context.Context, sender *ec.PublicKey, _ []byte) error {
		p.senders <- sender
		return nil
	})

	return p
}

// send signs payload and sends it to the client as a general message.
func (c *rawServerConn) send(t testing.TB, clientKey *ec.PublicKey, payload string) {
	t.Helper()

	require.NoError(t, c.peer.ToPeer(testCtx(t), []byte(payload), clientKey, int(waitFor.Milliseconds())))
}
