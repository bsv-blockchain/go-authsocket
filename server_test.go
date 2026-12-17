package authsocket_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-authsocket"
)

func TestNewServerOptions(t *testing.T) {
	t.Parallel()

	w, _ := newWallet(t)

	for _, tc := range []struct {
		name     string
		opts     authsocket.ServerOptions
		wantErr  error
		wantPath string
	}{
		{"defaults", authsocket.ServerOptions{Wallet: w}, nil, authsocket.DefaultPath},
		{"custom path gains a trailing slash", authsocket.ServerOptions{Wallet: w, Path: "/live"}, nil, "/live/"},
		{"custom path with slash", authsocket.ServerOptions{Wallet: w, Path: "/live/"}, nil, "/live/"},
		{"missing wallet", authsocket.ServerOptions{}, authsocket.ErrWalletRequired, ""},
		{"relative path", authsocket.ServerOptions{Wallet: w, Path: "live"}, authsocket.ErrInvalidOptions, ""},
		{"negative buffer", authsocket.ServerOptions{Wallet: w, MaxHTTPBufferSize: -1}, authsocket.ErrInvalidOptions, ""},
		{"negative payload", authsocket.ServerOptions{Wallet: w, MaxEventPayloadBytes: -1}, authsocket.ErrInvalidOptions, ""},
		{"negative handshakes", authsocket.ServerOptions{Wallet: w, MaxHandshakesPerConnection: -1}, authsocket.ErrInvalidOptions, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv, err := authsocket.NewServer(tc.opts)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, srv)

				return
			}

			require.NoError(t, err)
			t.Cleanup(func() { _ = srv.Close() })
			assert.Equal(t, tc.wantPath, srv.Path())
			assert.NotNil(t, srv.Handler())
		})
	}
}

func TestServerCustomPath(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, authsocket.ServerOptions{Path: "/live", Logger: slog.New(slog.DiscardHandler)}, echo)

	h, pongs := collect()

	c := newTestClient(t, srv.url, authsocket.ClientOptions{Path: "/live", Logger: slog.New(slog.DiscardHandler)})
	require.NoError(t, c.On("pong", h))
	connect(t, c)

	require.NoError(t, c.Emit(testCtx(t), "ping", true))
	assert.JSONEq(t, "true", string(receive(t, pongs)))
}

func TestSocketOnRejectsUnusableHandlers(t *testing.T) {
	t.Parallel()

	results := make(chan []error, 1)
	srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) {
		results <- []error{
			s.On("ok", nil),
			s.On("disconnect", func(json.RawMessage) {}),
			s.On("", func(json.RawMessage) {}),
		}

		s.OnDisconnect(nil)
	})
	c := newTestClient(t, srv.url, authsocket.ClientOptions{})
	connect(t, c)

	errs := receive(t, results)
	require.ErrorIs(t, errs[0], authsocket.ErrNilHandler)
	require.ErrorIs(t, errs[1], authsocket.ErrInvalidEventName)
	require.ErrorIs(t, errs[2], authsocket.ErrInvalidEventName)
}

func TestSocketEmitErrors(t *testing.T) {
	t.Parallel()

	accepted := make(chan *authsocket.Socket, 1)
	hello := make(chan struct{}, 1)
	srv := newTestServer(t, authsocket.ServerOptions{}, func(s *authsocket.Socket) {
		_ = s.On("hello", func(json.RawMessage) { hello <- struct{}{} })
		accepted <- s
	})
	c := newTestClient(t, srv.url, authsocket.ClientOptions{})
	onClient, clientReasons := reasons()
	c.OnDisconnect(onClient)
	connect(t, c)

	s := receive(t, accepted)
	require.ErrorIs(t, s.Emit(testCtx(t), "news", nil), authsocket.ErrNotAuthenticated)

	require.NoError(t, c.Emit(testCtx(t), "hello", nil))
	receive(t, hello)
	require.ErrorIs(t, s.Emit(testCtx(t), "_unknown", nil), authsocket.ErrInvalidEventName)
	require.ErrorIs(t, s.Emit(testCtx(t), "news", strings.Repeat("x", authsocket.DefaultMaxEventPayloadBytes)), authsocket.ErrPayloadTooLarge)

	require.NoError(t, c.Close())
	receive(t, clientReasons)
	require.Eventually(t, func() bool { return !s.Raw().Connected() }, waitFor, 5*time.Millisecond)
	require.ErrorIs(t, s.Emit(testCtx(t), "news", nil), authsocket.ErrDisconnected)
}

// TestServerDropsHostileClients sends, from a raw client, frames a
// well-behaved client never would. Each drops the connection with a namespace
// DISCONNECT and reports the reason to OnError.
func TestServerDropsHostileClients(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		opts      authsocket.ServerOptions
		act       func(t *testing.T, r *rawClient)
		wantErr   error
		wantPhase authsocket.ErrorPhase
		wantEvent string
	}{
		{
			name: "non-object authMessage",
			act: func(t *testing.T, r *rawClient) {
				require.NoError(t, r.sock.Emit(authsocket.AuthMessageEvent, "hello"))
			},
			wantErr:   authsocket.ErrInvalidAuthMessage,
			wantPhase: authsocket.PhaseAuthentication,
		},
		{
			name:      "empty authMessage",
			act:       func(t *testing.T, r *rawClient) { require.NoError(t, r.sock.Emit(authsocket.AuthMessageEvent)) },
			wantErr:   authsocket.ErrInvalidAuthMessage,
			wantPhase: authsocket.PhaseAuthentication,
		},
		{
			name: "malformed identity key",
			act: func(t *testing.T, r *rawClient) {
				require.NoError(t, r.sock.Emit(authsocket.AuthMessageEvent, map[string]any{"identityKey": "not-a-key"}))
			},
			wantErr:   authsocket.ErrInvalidAuthMessage,
			wantPhase: authsocket.PhaseAuthentication,
		},
		{
			name: "bad signature",
			act: func(t *testing.T, r *rawClient) {
				corrupt := func(m map[string]any) {
					if sig, ok := m["signature"].([]any); ok && m["messageType"] == string(auth.MessageTypeGeneral) {
						sig[len(sig)-1] = float64((int(sig[len(sig)-1].(float64)) + 1) % 256)
					}
				}
				r.mutate.Store(&corrupt)
				r.send(t, `{"eventName":"ping"}`)
			},
			wantPhase: authsocket.PhaseAuthentication,
		},
		{
			name: "too many handshakes",
			opts: authsocket.ServerOptions{MaxHandshakesPerConnection: 2},
			act: func(t *testing.T, r *rawClient) {
				for range 3 {
					require.NoError(t, r.tr.Send(testCtx(t), initialRequest(t, r)))
				}
			},
			wantErr:   authsocket.ErrTooManyHandshakes,
			wantPhase: authsocket.PhaseAuthentication,
		},
		{
			name: "oversize payload",
			opts: authsocket.ServerOptions{MaxEventPayloadBytes: 64},
			act: func(t *testing.T, r *rawClient) {
				r.send(t, `{"eventName":"ping","data":"`+strings.Repeat("x", 64)+`"}`)
			},
			wantErr:   authsocket.ErrPayloadTooLarge,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name:      "reserved event name",
			act:       func(t *testing.T, r *rawClient) { r.send(t, `{"eventName":"disconnect"}`) },
			wantErr:   authsocket.ErrInvalidEventName,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name:      "control character in event name",
			act:       func(t *testing.T, r *rawClient) { r.send(t, `{"eventName":"ping\u0007"}`) },
			wantErr:   authsocket.ErrInvalidEventName,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name:      "extra envelope key",
			act:       func(t *testing.T, r *rawClient) { r.send(t, `{"eventName":"ping","extra":1}`) },
			wantErr:   authsocket.ErrInvalidEnvelope,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name:      "invalid UTF-8",
			act:       func(t *testing.T, r *rawClient) { r.send(t, "{\"eventName\":\"ping\",\"data\":\"\xff\"}") },
			wantErr:   authsocket.ErrInvalidEnvelope,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name: "data nested too deep",
			act: func(t *testing.T, r *rawClient) {
				r.send(t, `{"eventName":"ping","data":`+strings.Repeat("[", 70)+strings.Repeat("]", 70)+`}`)
			},
			wantErr:   authsocket.ErrInvalidEnvelope,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name: "handler panics",
			act: func(t *testing.T, r *rawClient) {
				r.send(t, `{"eventName":"boom"}`)
			},
			wantErr:   authsocket.ErrHandlerPanic,
			wantPhase: authsocket.PhaseApplication,
			wantEvent: "boom",
		},
		{
			name:      "identity changes mid-connection",
			act:       changeIdentity,
			wantErr:   authsocket.ErrIdentityChanged,
			wantPhase: authsocket.PhaseApplication,
		},
		{
			name:      "replayed general message",
			act:       replayGeneral,
			wantErr:   auth.ErrReplayedNonce,
			wantPhase: authsocket.PhaseAuthentication,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := newTestServer(t, tc.opts, func(s *authsocket.Socket) {
				echo(s)
				_ = s.On("boom", func(json.RawMessage) { panic("boom") })
			})
			r := newRawClient(t, srv.url)

			tc.act(t, r)

			failure := srv.expectError(t)
			if tc.wantErr != nil {
				require.ErrorIs(t, failure.err, tc.wantErr)
			}

			require.Error(t, failure.err)
			assert.Equal(t, tc.wantPhase, failure.ec.Phase)
			assert.Equal(t, tc.wantEvent, failure.ec.EventName)
			assert.Equal(t, r.id, failure.ec.SocketID)
			r.expectDropped(t)
		})
	}
}

// initialRequest returns a handshake request with a fresh nonce: a replayed
// nonce would be refused by the Peer before the handshake cap is reached.
func initialRequest(t testing.TB, r *rawClient) *auth.AuthMessage {
	t.Helper()

	nonce := make([]byte, 32)
	_, err := rand.Read(nonce)
	require.NoError(t, err)

	return &auth.AuthMessage{
		Version:      auth.AUTH_VERSION,
		MessageType:  auth.MessageTypeInitialRequest,
		IdentityKey:  r.key,
		InitialNonce: base64.StdEncoding.EncodeToString(nonce),
	}
}

// changeIdentity signs one event as the raw client, then one as a second
// identity on the same connection. Each Peer also sees the other's handshake
// replies, which it cannot match to a session of its own; those errors are
// expected and ignored.
//
// The first event has no reply: the second Peer would reject a reply signed
// for the first, and stop handling frames before its own handshake.
func changeIdentity(t *testing.T, r *rawClient) {
	r.send(t, `{"eventName":"quiet"}`)

	second := attachRawPeer(t, r.sock)
	_ = second.peer.ToPeer(testCtx(t), []byte(`{"eventName":"ping"}`), nil, int(waitFor.Milliseconds()))
}

// replayGeneral sends one event, then the same signed frame again.
func replayGeneral(t *testing.T, r *rawClient) {
	frames := make(chan map[string]any, 1)
	capture := func(m map[string]any) {
		if m["messageType"] == string(auth.MessageTypeGeneral) {
			frames <- m
		}
	}
	r.mutate.Store(&capture)

	r.send(t, `{"eventName":"ping"}`)
	frame := receive(t, frames)
	require.NoError(t, r.sock.Emit(authsocket.AuthMessageEvent, frame))
}
