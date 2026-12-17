package authsocket

import (
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
)

// DefaultSessionResumeWindow is how long a closed connection's BRC-103
// sessions stay resumable. Socket.IO reconnects within seconds of a network
// blip; the window covers outages the server process itself survives.
const DefaultSessionResumeWindow = 10 * time.Minute

// pruneInterval bounds how often the store scans for expired sessions.
const pruneInterval = time.Second

// sessionStore lets a Socket.IO reconnect carry on with the BRC-103 session
// it had, as the TypeScript AuthSocketServer allows with its one process-wide
// SessionManager, without that manager's hazard: there, a reply to an
// identity key can go out under another connection's session.
//
// Here each connection looks sessions up by identity key among its own only.
// Another connection's session is reached only by its exact session nonce,
// which a client presents as yourNonce for the session it holds, and every
// message on it is still signed under that session. Replay claims on message
// nonces are process-wide, so a frame captured on one connection fails on the
// next.
type sessionStore struct {
	window time.Duration
	now    func() time.Time
	claims *auth.DefaultSessionManager // nonce claims only, never sessions

	mu        sync.Mutex
	sessions  map[string]*storedSession
	lastPrune time.Time
}

// storedSession is one session and the connections holding it.
type storedSession struct {
	s        *auth.PeerSession
	owners   int       // open connections holding it
	detached time.Time // when owners last dropped to 0
}

// newSessionStore keeps a session resumable for window after its last
// connection closes.
func newSessionStore(window time.Duration) *sessionStore {
	return &sessionStore{
		window:   window,
		now:      time.Now,
		claims:   auth.NewSessionManager(),
		sessions: map[string]*storedSession{},
	}
}

// conn returns the session manager for one connection. Call release when the
// connection closes.
func (st *sessionStore) conn() *connSessions {
	return &connSessions{store: st, local: auth.NewSessionManager(), held: map[string]struct{}{}}
}

// attach records that a connection holds s.
func (st *sessionStore) attach(s *auth.PeerSession) {
	st.mu.Lock()
	defer st.mu.Unlock()

	st.pruneLocked()

	if e := st.sessions[s.SessionNonce]; e != nil {
		e.s = s
		e.owners++

		return
	}

	st.sessions[s.SessionNonce] = &storedSession{s: s, owners: 1}
}

// adopt hands the session with this exact nonce to another connection.
func (st *sessionStore) adopt(nonce string) *auth.PeerSession {
	st.mu.Lock()
	defer st.mu.Unlock()

	e := st.sessions[nonce]
	if e == nil || st.expiredLocked(e) {
		return nil
	}

	e.owners++

	return e.s
}

// has reports whether a live or resumable session has this nonce.
func (st *sessionStore) has(nonce string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()

	e := st.sessions[nonce]

	return e != nil && !st.expiredLocked(e)
}

// detach records that a connection no longer holds the session.
func (st *sessionStore) detach(nonce string) {
	st.mu.Lock()
	defer st.mu.Unlock()

	if e := st.sessions[nonce]; e != nil && e.owners > 0 {
		e.owners--
		if e.owners == 0 {
			e.detached = st.now()
		}
	}
}

// remove forgets a session and its nonce claims.
func (st *sessionStore) remove(nonce string) {
	st.mu.Lock()
	defer st.mu.Unlock()

	st.dropLocked(nonce)
}

// expiredLocked reports a session no connection holds whose window has passed.
func (st *sessionStore) expiredLocked(e *storedSession) bool {
	return e.owners == 0 && st.now().Sub(e.detached) > st.window
}

// dropLocked forgets a session and its nonce claims.
func (st *sessionStore) dropLocked(nonce string) {
	delete(st.sessions, nonce)
	st.claims.RemoveSession(&auth.PeerSession{SessionNonce: nonce})
}

// pruneLocked forgets expired sessions, at most once per pruneInterval.
func (st *sessionStore) pruneLocked() {
	now := st.now()
	if now.Sub(st.lastPrune) < pruneInterval {
		return
	}

	st.lastPrune = now

	for nonce, e := range st.sessions {
		if st.expiredLocked(e) {
			st.dropLocked(nonce)
		}
	}
}

// connSessions is one connection's auth.SessionManager and auth.NonceClaimer.
type connSessions struct {
	store *sessionStore
	local *auth.DefaultSessionManager

	mu       sync.Mutex
	held     map[string]struct{}
	released bool
}

var (
	_ auth.SessionManager = (*connSessions)(nil)
	_ auth.NonceClaimer   = (*connSessions)(nil)
)

// AddSession implements auth.SessionManager.
func (c *connSessions) AddSession(s *auth.PeerSession) error {
	if err := c.local.AddSession(s); err != nil {
		return err
	}

	c.hold(s)

	return nil
}

// UpdateSession implements auth.SessionManager.
func (c *connSessions) UpdateSession(s *auth.PeerSession) {
	c.local.UpdateSession(s)

	if s.SessionNonce != "" {
		c.hold(s)
	}
}

// GetSession implements auth.SessionManager: this connection's sessions by
// nonce or identity key, then another connection's by its exact nonce only.
func (c *connSessions) GetSession(id string) (*auth.PeerSession, error) {
	if s, err := c.local.GetSession(id); err == nil && s != nil {
		return s, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.released {
		return nil, auth.ErrSessionNotFound
	}

	s := c.store.adopt(id)
	if s == nil {
		return nil, auth.ErrSessionNotFound
	}

	c.held[id] = struct{}{}
	_ = c.local.AddSession(s)

	return s, nil
}

// HasSession implements auth.SessionManager.
func (c *connSessions) HasSession(id string) bool {
	return c.local.HasSession(id) || c.store.has(id)
}

// RemoveSession implements auth.SessionManager.
func (c *connSessions) RemoveSession(s *auth.PeerSession) {
	c.local.RemoveSession(s)

	c.mu.Lock()
	delete(c.held, s.SessionNonce)
	c.mu.Unlock()

	c.store.remove(s.SessionNonce)
}

// ClaimMessageNonce implements auth.NonceClaimer, process-wide.
func (c *connSessions) ClaimMessageNonce(sessionNonce, messageNonce string) bool {
	return c.store.claims.ClaimMessageNonce(sessionNonce, messageNonce)
}

// ClaimInitialRequestNonce implements auth.NonceClaimer, process-wide.
func (c *connSessions) ClaimInitialRequestNonce(identityKey, initialNonce string) bool {
	return c.store.claims.ClaimInitialRequestNonce(identityKey, initialNonce)
}

// release marks the connection closed: its sessions stay resumable for the
// store's window.
func (c *connSessions) release() {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.released {
		return
	}

	c.released = true

	for nonce := range c.held {
		c.store.detach(nonce)
	}

	c.held = nil
}

// hold records that this connection holds s.
func (c *connSessions) hold(s *auth.PeerSession) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.held[s.SessionNonce]; ok || c.released {
		return
	}

	c.held[s.SessionNonce] = struct{}{}
	c.store.attach(s)
}
