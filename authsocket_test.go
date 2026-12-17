package authsocket_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	engine "github.com/zishang520/socket.io/clients/engine/v3"
	client "github.com/zishang520/socket.io/clients/socket/v3"
	"github.com/zishang520/socket.io/v3/pkg/types"

	"github.com/bsv-blockchain/go-authsocket"
)

// waitFor bounds every wait in these tests. Each step takes milliseconds
// against a local server; the bound only matters when one hangs.
const waitFor = 10 * time.Second

// newWallet returns a wallet with a fresh identity key.
func newWallet(t testing.TB) (wallet.Interface, *ec.PublicKey) {
	t.Helper()

	k, err := ec.NewPrivateKey()
	require.NoError(t, err)

	return walletFor(t, k), k.PubKey()
}

// walletFor returns a wallet that signs with k.
func walletFor(t testing.TB, k *ec.PrivateKey) wallet.Interface {
	t.Helper()

	w, err := wallet.NewCompletedProtoWallet(k)
	require.NoError(t, err)

	return w
}

// testCtx returns a context bounded by waitFor.
func testCtx(t testing.TB) context.Context {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), waitFor)
	t.Cleanup(cancel)

	return ctx
}

// reportedError is one call to an ErrorHandler.
type reportedError struct {
	err error
	ec  authsocket.ErrorContext
}

// errorSink returns an ErrorHandler that sends each call on the channel.
func errorSink() (authsocket.ErrorHandler, chan reportedError) {
	ch := make(chan reportedError, 16)

	return func(err error, ec authsocket.ErrorContext) {
		select {
		case ch <- reportedError{err, ec}:
		default:
		}
	}, ch
}

// testServer is a Server mounted on an httptest server.
type testServer struct {
	*authsocket.Server

	http   *httptest.Server
	url    string
	key    *ec.PublicKey
	errors chan reportedError
}

// newTestServer starts a Server whose connections are set up by setup.
// Errors reported to OnError are sent on the returned server's errors.
func newTestServer(t testing.TB, opts authsocket.ServerOptions, setup func(*authsocket.Socket)) *testServer {
	t.Helper()

	ts := &testServer{}
	if opts.Wallet == nil {
		opts.Wallet, ts.key = newWallet(t)
	}

	opts.OnError, ts.errors = errorSink()

	srv, err := authsocket.NewServer(opts)
	require.NoError(t, err)

	if setup != nil {
		srv.OnConnection(setup)
	}

	mux := http.NewServeMux()
	mux.Handle(srv.Path(), srv.Handler())

	ts.Server = srv
	ts.http = httptest.NewServer(mux)
	ts.url = ts.http.URL

	t.Cleanup(func() {
		_ = srv.Close()
		ts.http.Close()
	})

	return ts
}

// expectError waits for the server to report an error.
func (ts *testServer) expectError(t testing.TB) reportedError {
	t.Helper()

	return receive(t, ts.errors)
}

// echo answers "ping" with "pong" carrying the same data.
func echo(s *authsocket.Socket) {
	_ = s.On("ping", func(data json.RawMessage) {
		_ = s.Emit(context.Background(), "pong", data)
	})
}

// newTestClient returns a client for url that is closed when the test ends.
func newTestClient(t testing.TB, url string, opts authsocket.ClientOptions) *authsocket.Client {
	t.Helper()

	if opts.Wallet == nil {
		opts.Wallet, _ = newWallet(t)
	}

	c, err := authsocket.NewClient(url, opts)
	require.NoError(t, err)

	t.Cleanup(func() { _ = c.Close() })

	return c
}

// connect connects c, failing the test on error.
func connect(t testing.TB, c *authsocket.Client) {
	t.Helper()

	require.NoError(t, c.Connect(testCtx(t)))
}

// collect returns a handler that sends each event's data on the channel.
func collect() (authsocket.Handler, <-chan json.RawMessage) {
	ch := make(chan json.RawMessage, 16)

	return func(data json.RawMessage) { ch <- data }, ch
}

// reasons returns a disconnect callback that sends each reason on the channel.
func reasons() (func(string), <-chan string) {
	ch := make(chan string, 4)

	return func(reason string) { ch <- reason }, ch
}

// receive waits for one value on ch.
func receive[T any](t testing.TB, ch <-chan T) T {
	t.Helper()

	select {
	case v := <-ch:
		return v
	case <-time.After(waitFor):
		require.FailNow(t, "timed out waiting for a value")
	}

	var zero T

	return zero
}

// rawClient is a zishang520 client socket driving a hand-built BRC-103 Peer:
// a client that can send what a well-behaved Client never would.
type rawClient struct {
	sock *client.Socket
	id   string // the socket id; the client clears sock.Id() on disconnect
	tr   *authsocket.Transport
	peer *auth.Peer
	key  *ec.PublicKey
	gone <-chan string

	// mutate, when set, edits each outgoing AuthMessage object.
	mutate atomic.Pointer[func(map[string]any)]
}

// newRawClient dials url and starts a Peer over the connection.
func newRawClient(t testing.TB, url string) *rawClient {
	t.Helper()

	return attachRawPeer(t, dialRaw(t, url))
}

// attachRawPeer starts a Peer with a fresh identity over sock.
func attachRawPeer(t testing.TB, sock *client.Socket) *rawClient {
	t.Helper()

	r := &rawClient{sock: sock, id: sock.Id()}

	gone := make(chan string, 1)
	_ = r.sock.On("disconnect", func(args ...any) {
		reason, _ := args[0].(string)
		select {
		case gone <- reason:
		default:
		}
	})
	r.gone = gone

	r.tr = authsocket.NewTransport(func(event string, args ...any) error {
		if m := r.mutate.Load(); m != nil && len(args) > 0 {
			if obj, ok := args[0].(map[string]any); ok {
				(*m)(obj)
			}
		}

		return r.sock.Emit(event, args...)
	}, func(error) {})
	require.NoError(t, r.sock.On(authsocket.AuthMessageEvent, r.tr.Receive))

	var w wallet.Interface

	w, r.key = newWallet(t)
	r.peer = auth.NewPeer(&auth.PeerOptions{Wallet: w, Transport: r.tr, Logger: discard()})

	return r
}

// discard returns a logger that drops everything, for Peers that are
// expected to reject frames meant for another Peer.
func discard() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// send signs payload and sends it as a general message, running the
// handshake first if the Peer has no session.
func (r *rawClient) send(t testing.TB, payload string) {
	t.Helper()

	require.NoError(t, r.peer.ToPeer(testCtx(t), []byte(payload), nil, int(waitFor.Milliseconds())))
}

// expectDropped waits for the server to drop the connection.
func (r *rawClient) expectDropped(t testing.TB) {
	t.Helper()

	assert.Equal(t, "io server disconnect", receive(t, r.gone))
}

// dialRaw returns a connected zishang520 client for url, disconnected when
// the test ends. It works around the client's connect races the way
// Client.Connect does, with a simpler fixed wait.
func dialRaw(t testing.TB, url string) *client.Socket {
	t.Helper()

	opts := client.DefaultOptions()
	opts.SetAutoConnect(false)
	opts.SetReconnection(false)
	opts.SetForceNew(true)
	opts.SetTransports(types.NewSet[engine.TransportCtor](&engine.WebSocketBuilder{}))

	c, err := client.Connect(url, opts)
	require.NoError(t, err)
	t.Cleanup(func() { c.Disconnect() })

	for dial := 1; ; dial++ {
		opened := make(chan error, 1)

		c.Io().Open(func(err error) {
			select {
			case opened <- err:
			default:
			}
		})

		select {
		case err = <-opened:
			require.NoError(t, err)
			c.Connect()
			require.Eventually(t, c.Connected, waitFor, 5*time.Millisecond, "no connect")

			return c
		case <-time.After(2 * time.Second):
		}

		require.Less(t, dial, 3, "client missed the engine.io handshake on 3 dials")
		c.Disconnect()
	}
}

func TestClientServerPingPong(t *testing.T) {
	t.Parallel()

	accepted := make(chan *authsocket.Socket, 1)
	srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) {
		echo(s)

		accepted <- s
	})

	clientWallet, clientKey := newWallet(t)
	c := newTestClient(t, srv.url, authsocket.ClientOptions{Wallet: clientWallet})

	h, pongs := collect()
	require.NoError(t, c.On("pong", h))
	connect(t, c)

	assert.True(t, c.Connected())
	assert.NotEmpty(t, c.ID())
	assert.True(t, c.ServerIdentityKey().IsEqual(srv.key))

	s := receive(t, accepted)
	assert.Nil(t, s.IdentityKey(), "identity is bound by the first signed event, not the handshake")

	require.NoError(t, c.Emit(testCtx(t), "ping", map[string]any{"n": 1, "bytes": authsocket.Bytes{0, 255}}))
	assert.JSONEq(t, `{"n":1,"bytes":[0,255]}`, string(receive(t, pongs)))

	assert.True(t, s.IdentityKey().IsEqual(clientKey))
	assert.Equal(t, c.ID(), s.ID())
	assert.NotNil(t, s.Raw())
}

func TestClientServerEventWithoutData(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, authsocket.ServerOptions{}, echo)
	c := newTestClient(t, srv.url, authsocket.ClientOptions{})

	h, pongs := collect()
	require.NoError(t, c.On("pong", h))
	connect(t, c)

	require.NoError(t, c.Emit(testCtx(t), "ping", nil))
	assert.Nil(t, receive(t, pongs))
}

func TestClientServerHandlersRunInOrder(t *testing.T) {
	t.Parallel()

	var order []int

	done := make(chan struct{})
	srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) {
		_ = s.On("tick", func(json.RawMessage) { order = append(order, 1) })
		_ = s.On("tick", func(json.RawMessage) { order = append(order, 2); close(done) })
	})
	c := newTestClient(t, srv.url, authsocket.ClientOptions{})
	connect(t, c)

	require.NoError(t, c.Emit(testCtx(t), "tick", nil))
	receive(t, done)
	assert.Equal(t, []int{1, 2}, order)
}

func TestServerEmitBroadcastsToAuthenticatedSockets(t *testing.T) {
	t.Parallel()

	hellos := make(chan struct{}, 8)
	srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) {
		_ = s.On("hello", func(json.RawMessage) { hellos <- struct{}{} })
	})

	const authenticated = 3

	newsFeeds := make([]<-chan json.RawMessage, authenticated)

	for i := range newsFeeds {
		c := newTestClient(t, srv.url, authsocket.ClientOptions{})

		var h authsocket.Handler

		h, newsFeeds[i] = collect()
		require.NoError(t, c.On("news", h))
		connect(t, c)
		require.NoError(t, c.Emit(testCtx(t), "hello", nil))
		receive(t, hellos)
	}

	// A connected client that has not sent a signed event has no identity
	// to sign to, so the broadcast skips it.
	silent := newTestClient(t, srv.url, authsocket.ClientOptions{})
	h, silentNews := collect()
	require.NoError(t, silent.On("news", h))
	connect(t, silent)

	require.Len(t, srv.Sockets(), authenticated+1)
	require.NoError(t, srv.Emit(testCtx(t), "news", "extra"))

	for _, feed := range newsFeeds {
		assert.JSONEq(t, `"extra"`, string(receive(t, feed)))
	}

	select {
	case data := <-silentNews:
		assert.Failf(t, "unauthenticated socket got the broadcast", "%s", data)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestServerEmitRejectsInvalidEvent(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, authsocket.ServerOptions{}, nil)
	require.ErrorIs(t, srv.Emit(testCtx(t), "disconnect", nil), authsocket.ErrInvalidEventName)
}

func TestClientPinnedServerIdentity(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, authsocket.ServerOptions{}, echo)

	t.Run("matching pin connects", func(t *testing.T) {
		t.Parallel()

		c := newTestClient(t, srv.url, authsocket.ClientOptions{ExpectedServerIdentityKey: srv.key})
		connect(t, c)
		assert.True(t, c.ServerIdentityKey().IsEqual(srv.key))
	})

	t.Run("mismatched pin fails without waiting for the timeout", func(t *testing.T) {
		t.Parallel()

		_, other := newWallet(t)
		c := newTestClient(t, srv.url, authsocket.ClientOptions{ExpectedServerIdentityKey: other})

		start := time.Now()
		err := c.Connect(testCtx(t))
		require.ErrorIs(t, err, authsocket.ErrServerIdentityMismatch)
		assert.Less(t, time.Since(start), authsocket.DefaultConnectTimeout/2)
		assert.False(t, c.Connected())
		assert.Nil(t, c.ServerIdentityKey())
	})
}

func TestDisconnectCallbacks(t *testing.T) {
	t.Parallel()

	t.Run("client close reaches the server", func(t *testing.T) {
		t.Parallel()

		onServer, serverReasons := reasons()
		srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) { s.OnDisconnect(onServer) })
		c := newTestClient(t, srv.url, authsocket.ClientOptions{})

		onClient, clientReasons := reasons()
		c.OnDisconnect(onClient)
		c.OnDisconnect(nil)
		connect(t, c)

		require.NoError(t, c.Close())
		assert.Equal(t, "io client disconnect", receive(t, clientReasons))
		// The client closes its transport right after its DISCONNECT packet,
		// so the server sees whichever arrives first.
		assert.Contains(t, []string{"client namespace disconnect", "transport close"}, receive(t, serverReasons))
		assert.Eventually(t, func() bool { return len(srv.Sockets()) == 0 }, waitFor, 5*time.Millisecond)
	})

	t.Run("server disconnect reaches the client", func(t *testing.T) {
		t.Parallel()

		accepted := make(chan *authsocket.Socket, 1)
		srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) { accepted <- s })
		c := newTestClient(t, srv.url, authsocket.ClientOptions{})

		onClient, clientReasons := reasons()
		c.OnDisconnect(onClient)
		connect(t, c)

		receive(t, accepted).Disconnect()
		assert.Equal(t, "io server disconnect", receive(t, clientReasons))
		assert.False(t, c.Connected())
		require.ErrorIs(t, c.Emit(testCtx(t), "ping", nil), authsocket.ErrDisconnected)
	})

	t.Run("server close reaches every client", func(t *testing.T) {
		t.Parallel()

		srv := newTestServer(t, authsocket.ServerOptions{}, nil)
		c := newTestClient(t, srv.url, authsocket.ClientOptions{})

		onClient, clientReasons := reasons()
		c.OnDisconnect(onClient)
		connect(t, c)

		require.NoError(t, srv.Close())
		require.NoError(t, srv.Close(), "Close is idempotent")
		assert.NotEmpty(t, receive(t, clientReasons))
		assert.Empty(t, srv.Sockets())
	})
}

func TestClientReconnectsWithFreshHandshake(t *testing.T) {
	t.Parallel()

	accepted := make(chan *authsocket.Socket, 2)
	srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) {
		echo(s)

		accepted <- s
	})
	c := newTestClient(t, srv.url, authsocket.ClientOptions{})

	h, pongs := collect()
	require.NoError(t, c.On("pong", h))

	onClient, clientReasons := reasons()
	c.OnDisconnect(onClient)
	connect(t, c)
	require.ErrorIs(t, c.Connect(testCtx(t)), authsocket.ErrAlreadyConnected)

	receive(t, accepted).Disconnect()
	receive(t, clientReasons)

	connect(t, c)
	require.NoError(t, c.Emit(testCtx(t), "ping", "again"))
	assert.JSONEq(t, `"again"`, string(receive(t, pongs)))
	assert.NotNil(t, receive(t, accepted).IdentityKey())
}

// TestSessionResumesAfterReconnect reconnects the way socket.io-client does:
// the same Peer, and so the same BRC-103 session, on a new connection. The
// server's new connection accepts the session without a new handshake.
func TestSessionResumesAfterReconnect(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		window time.Duration
		resume bool
	}{
		{"default window resumes", 0, true},
		{"negative window disables resume", -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			connected := make(chan *authsocket.Socket, 2)
			srv := newTestServer(t, authsocket.ServerOptions{SessionResumeWindow: tc.window}, func(s *authsocket.Socket) {
				echo(s)

				connected <- s
			})

			r := newResumingClient(t)
			pongs := make(chan []byte, 4)

			r.peer.ListenForGeneralMessages(func(_ context.Context, _ *ec.PublicKey, payload []byte) error {
				pongs <- payload
				return nil
			})

			first := r.attach(t, srv.url)
			require.NoError(t, r.peer.ToPeer(testCtx(t), []byte(`{"eventName":"ping","data":1}`), nil, 5_000))
			assert.JSONEq(t, `{"eventName":"pong","data":1}`, string(receive(t, pongs)))

			onServer, serverReasons := reasons()
			receive(t, connected).OnDisconnect(onServer)
			first.Disconnect()
			receive(t, serverReasons)

			handshakes := r.handshakes.Load()
			r.attach(t, srv.url)
			second := receive(t, connected)
			require.NoError(t, r.peer.ToPeer(testCtx(t), []byte(`{"eventName":"ping","data":2}`), nil, 5_000))

			if !tc.resume {
				failure := srv.expectError(t)
				require.ErrorIs(t, failure.err, auth.ErrSessionNotFound)
				assert.Equal(t, authsocket.PhaseAuthentication, failure.ec.Phase)

				return
			}

			assert.JSONEq(t, `{"eventName":"pong","data":2}`, string(receive(t, pongs)))
			assert.Equal(t, handshakes, r.handshakes.Load(), "the resumed session needed no handshake")
			assert.True(t, second.IdentityKey().IsEqual(r.key))
		})
	}
}

// resumingClient is one BRC-103 Peer that moves between connections, as a
// socket.io-client reconnect does.
type resumingClient struct {
	tr         *authsocket.Transport
	peer       *auth.Peer
	key        *ec.PublicKey
	sock       atomic.Pointer[client.Socket]
	handshakes atomic.Int32
}

func newResumingClient(t testing.TB) *resumingClient {
	t.Helper()

	r := &resumingClient{}
	r.tr = authsocket.NewTransport(func(event string, args ...any) error {
		if m, ok := args[0].(map[string]any); ok && m["messageType"] == string(auth.MessageTypeInitialRequest) {
			r.handshakes.Add(1)
		}

		return r.sock.Load().Emit(event, args...)
	}, func(err error) { t.Errorf("client transport: %v", err) })

	var w wallet.Interface

	w, r.key = newWallet(t)
	r.peer = auth.NewPeer(&auth.PeerOptions{Wallet: w, Transport: r.tr})

	return r
}

// attach moves the Peer onto a new connection to url.
func (r *resumingClient) attach(t testing.TB, url string) *client.Socket {
	t.Helper()

	sock := dialRaw(t, url)
	require.NoError(t, sock.On(authsocket.AuthMessageEvent, r.tr.Receive))
	r.sock.Store(sock)

	return sock
}

func TestServerOnConnectionHandlers(t *testing.T) {
	t.Parallel()

	var calls sync.WaitGroup

	calls.Add(2)

	srv := newTestServer(t, authsocket.ServerOptions{}, func(*authsocket.Socket) { calls.Done() })
	srv.OnConnection(func(*authsocket.Socket) { calls.Done() })
	srv.OnConnection(nil)

	c := newTestClient(t, srv.url, authsocket.ClientOptions{})
	connect(t, c)

	done := make(chan struct{})

	go func() {
		calls.Wait()
		close(done)
	}()

	receive(t, done)
}
