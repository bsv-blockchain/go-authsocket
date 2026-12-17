package authsocket

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newIdleConn returns a connection that never dials, for the failure paths
// a live socket cannot reach on demand.
func newIdleConn(t *testing.T, opts ClientOptions) *clientConn {
	t.Helper()

	k, err := ec.NewPrivateKey()
	require.NoError(t, err)

	opts.Wallet, err = wallet.NewCompletedProtoWallet(k)
	require.NoError(t, err)

	c, err := NewClient("http://127.0.0.1:1", opts)
	require.NoError(t, err)

	cc, err := newClientConn(c)
	require.NoError(t, err)

	return cc
}

func TestClientConnMapsSessionPeerMismatch(t *testing.T) {
	t.Parallel()

	k, err := ec.NewPrivateKey()
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		pin     *ec.PublicKey
		wantErr error
	}{
		{"without a pin, the identity changed", nil, ErrIdentityChanged},
		{"with a pin, it was not matched", k.PubKey(), ErrServerIdentityMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cc := newIdleConn(t, ClientOptions{ExpectedServerIdentityKey: tc.pin})
			cc.onTransportError(auth.ErrSessionPeerMismatch)

			require.ErrorIs(t, cc.failure(), tc.wantErr)
			require.ErrorIs(t, cc.failure(), auth.ErrSessionPeerMismatch)
			assert.True(t, cc.isDown())

			// Only the first failure counts.
			cc.fail(PhaseApplication, "", ErrHandlerPanic)
			require.ErrorIs(t, cc.failure(), tc.wantErr)
		})
	}
}

func TestClientConnRejectsUnauthenticatedSession(t *testing.T) {
	t.Parallel()

	cc := newIdleConn(t, ClientOptions{})

	k, err := ec.NewPrivateKey()
	require.NoError(t, err)

	err = cc.verifySession(&auth.PeerSession{PeerIdentityKey: k.PubKey(), IsAuthenticated: false})
	require.ErrorIs(t, err, ErrConnectFailed)
}

// errPeer stands in for an error from the go-sdk Peer.
var errPeer = errors.New("peer error")

func TestClientConnCause(t *testing.T) {
	t.Parallel()

	cc := newIdleConn(t, ClientOptions{})
	require.ErrorIs(t, cc.cause(context.Background(), errPeer), errPeer)
	require.ErrorIs(t, cc.cause(context.Background(), errPeer), ErrConnectFailed)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, cc.cause(ctx, errPeer), context.Canceled)

	cc.close()
	require.ErrorIs(t, cc.cause(ctx, errPeer), ErrDisconnected)
}

func TestClientConnCheckDialBeforeTheDialReturns(t *testing.T) {
	t.Parallel()

	cc := newIdleConn(t, ClientOptions{})

	done, err := cc.checkDial(&dialWatch{}, time.Now())
	assert.False(t, done)
	require.NoError(t, err)
}

func TestServerIgnoresMalformedConnectionEvents(t *testing.T) {
	t.Parallel()

	k, err := ec.NewPrivateKey()
	require.NoError(t, err)

	w, err := wallet.NewCompletedProtoWallet(k)
	require.NoError(t, err)

	srv, err := NewServer(ServerOptions{Wallet: w})
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Close() })

	srv.handleConnection()
	srv.handleConnection("not a socket")
	assert.Empty(t, srv.Sockets())
}
