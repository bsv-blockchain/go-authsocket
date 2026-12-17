package authsocket

import (
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeClock is a settable clock for sessionStore.now.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// testWindow is the resume window of the stores in these tests.
const testWindow = time.Minute

// newTestStore returns a store with testWindow whose clock the test controls.
func newTestStore() (*sessionStore, *fakeClock) {
	clock := &fakeClock{t: time.Unix(1_000, 0)}
	st := newSessionStore(testWindow)
	st.now = clock.now

	return st, clock
}

func testSession(t *testing.T, nonce string, key *ec.PublicKey, lastUpdate int64) *auth.PeerSession {
	t.Helper()

	return &auth.PeerSession{IsAuthenticated: true, SessionNonce: nonce, PeerIdentityKey: key, LastUpdate: lastUpdate}
}

func testIdentity(t *testing.T) *ec.PublicKey {
	t.Helper()

	k, err := ec.NewPrivateKey()
	require.NoError(t, err)

	return k.PubKey()
}

// TestConnSessionsIdentityLookupStaysLocal is two tabs of one wallet: a reply
// to the identity key on one connection must use that connection's session,
// never the other tab's newer one, the hazard of @bsv/authsocket's shared
// SessionManager.
func TestConnSessionsIdentityLookupStaysLocal(t *testing.T) {
	t.Parallel()

	st, _ := newTestStore()
	key := testIdentity(t)
	a, b := st.conn(), st.conn()
	require.NoError(t, a.AddSession(testSession(t, "tab-a", key, 1)))
	require.NoError(t, b.AddSession(testSession(t, "tab-b", key, 2)))

	for name, c := range map[string]*connSessions{"tab-a": a, "tab-b": b} {
		s, err := c.GetSession(key.ToDERHex())
		require.NoError(t, err)
		assert.Equal(t, name, s.SessionNonce)
	}
}

// TestConnSessionsReplayIsProcessWide checks that a nonce claimed on one
// connection is a replay on any other.
func TestConnSessionsReplayIsProcessWide(t *testing.T) {
	t.Parallel()

	st, _ := newTestStore()
	require.True(t, st.conn().ClaimMessageNonce("s", "m"))
	assert.False(t, st.conn().ClaimMessageNonce("s", "m"), "replay accepted on another connection")

	require.True(t, st.conn().ClaimInitialRequestNonce("key", "n"))
	assert.False(t, st.conn().ClaimInitialRequestNonce("key", "n"), "replayed handshake accepted on another connection")
}

// TestConnSessionsRemoveIsProcessWide checks that a session its Peer removes
// is gone for every connection, not only its own.
func TestConnSessionsRemoveIsProcessWide(t *testing.T) {
	t.Parallel()

	st, _ := newTestStore()
	owner, other := st.conn(), st.conn()
	s := testSession(t, "n", testIdentity(t), 1)
	require.NoError(t, owner.AddSession(s))
	require.True(t, other.HasSession("n"), "open session not visible by nonce")

	owner.RemoveSession(s)
	assert.False(t, owner.HasSession("n"))
	assert.False(t, other.HasSession("n"))

	_, err := other.GetSession("n")
	require.ErrorIs(t, err, auth.ErrSessionNotFound)
}

// TestConnSessionsResumeWindow checks that a closed connection's session is
// resumable for the window, then gone.
func TestConnSessionsResumeWindow(t *testing.T) {
	t.Parallel()

	st, clock := newTestStore()
	old := st.conn()
	require.NoError(t, old.AddSession(testSession(t, "n", testIdentity(t), 1)))

	probe := st.conn()
	s, err := probe.GetSession("n")
	require.NoError(t, err, "open connection's session not resumable")
	assert.Equal(t, "n", s.SessionNonce)

	probe.release()
	old.release()
	old.release() // idempotent

	clock.advance(59 * time.Second)

	resumed := st.conn()
	_, err = resumed.GetSession("n")
	require.NoError(t, err, "within the window")
	resumed.release()

	clock.advance(61 * time.Second)

	_, err = st.conn().GetSession("n")
	require.ErrorIs(t, err, auth.ErrSessionNotFound, "resumed after the window")
	assert.False(t, st.conn().HasSession("n"))
}

// TestSessionStorePrunesExpiredSessions checks that an attach forgets
// sessions past their window, at most once per pruneInterval.
func TestSessionStorePrunesExpiredSessions(t *testing.T) {
	t.Parallel()

	st, clock := newTestStore()
	old := st.conn()
	require.NoError(t, old.AddSession(testSession(t, "stale", testIdentity(t), 1)))
	old.release()

	clock.advance(2 * time.Minute)
	require.NoError(t, st.conn().AddSession(testSession(t, "fresh", testIdentity(t), 2)))
	assert.NotContains(t, st.sessions, "stale")
	assert.Contains(t, st.sessions, "fresh")

	// Within pruneInterval of the last prune, an attach does not scan again.
	later := st.conn()
	require.NoError(t, later.AddSession(testSession(t, "short-lived", testIdentity(t), 3)))
	later.release()
	clock.advance(time.Minute + pruneInterval/2)

	st.lastPrune = clock.t
	require.NoError(t, st.conn().AddSession(testSession(t, "another", testIdentity(t), 4)))
	assert.Contains(t, st.sessions, "short-lived")
}

// TestConnSessionsUpdateAndRelease covers sessions that gain their nonce in
// an update, and a released connection, which adopts nothing more.
func TestConnSessionsUpdateAndRelease(t *testing.T) {
	t.Parallel()

	st, _ := newTestStore()
	c := st.conn()

	s := testSession(t, "", testIdentity(t), 1)
	c.UpdateSession(s)
	assert.Empty(t, st.sessions, "a session without a nonce is not stored")

	s.SessionNonce = "n"
	c.UpdateSession(s)
	c.UpdateSession(s) // held once
	assert.Equal(t, 1, st.sessions["n"].owners)

	other := st.conn()
	require.NoError(t, other.AddSession(testSession(t, "m", testIdentity(t), 2)))

	c.release()
	_, err := c.GetSession("m")
	require.ErrorIs(t, err, auth.ErrSessionNotFound, "a released connection adopts nothing")

	c.UpdateSession(testSession(t, "late", testIdentity(t), 3))
	assert.NotContains(t, st.sessions, "late", "a released connection holds nothing new")
}

// TestSessionStoreCountsOwners checks that a session two connections hold
// stays resumable until both release it.
func TestSessionStoreCountsOwners(t *testing.T) {
	t.Parallel()

	st, clock := newTestStore()
	a, b := st.conn(), st.conn()
	s := testSession(t, "shared", testIdentity(t), 1)
	require.NoError(t, a.AddSession(s))
	require.NoError(t, b.AddSession(s))
	assert.Equal(t, 2, st.sessions["shared"].owners)

	a.release()
	clock.advance(2 * time.Minute)
	assert.True(t, st.has("shared"), "still held by the other connection")

	b.release()
	clock.advance(2 * time.Minute)
	assert.False(t, st.has("shared"))
}

func TestConnSessionsAddSessionError(t *testing.T) {
	t.Parallel()

	st, _ := newTestStore()
	require.Error(t, st.conn().AddSession(&auth.PeerSession{}), "a session needs a nonce")
	assert.Empty(t, st.sessions)
}
