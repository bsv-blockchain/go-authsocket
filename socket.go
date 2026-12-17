package authsocket

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/zishang520/socket.io/servers/socket/v3"
)

// dropGrace is how long Disconnect leaves the connection open for the
// DISCONNECT packet to go out; a Socket.IO client closes it itself on receipt.
const dropGrace = time.Second

// Socket is one authenticated client connection on a Server: the Go side of
// AuthSocket in @bsv/authsocket. Each Socket runs its own BRC-103 Peer.
//
// The first identity that signs a message on the connection is bound to it.
// A signed message from any other identity, a payload that does not decode,
// or a handler panic drops the connection and is reported to OnError.
type Socket struct {
	server   *Server
	raw      *socket.Socket
	peer     *auth.Peer
	sessions *connSessions // nil when session resume is disabled

	mu           sync.RWMutex
	identityKey  *ec.PublicKey
	handlers     map[string][]Handler
	onDisconnect []func(reason string)

	dropped atomic.Bool
	gone    sync.Once
}

// newSocket starts a BRC-103 Peer for raw that signs with the server's wallet.
func newSocket(srv *Server, raw *socket.Socket) (*Socket, error) {
	s := &Socket{server: srv, raw: raw, handlers: map[string][]Handler{}}

	tr := NewTransport(raw.Emit, func(err error) { s.drop(PhaseAuthentication, "", err) })
	tr.maxHandshakes = int64(srv.opts.MaxHandshakesPerConnection)

	if err := raw.On(AuthMessageEvent, tr.Receive); err != nil {
		return nil, fmt.Errorf("register %s listener: %w", AuthMessageEvent, err)
	}

	peerOpts := &auth.PeerOptions{
		Wallet:                srv.opts.Wallet,
		Transport:             tr,
		CertificatesToRequest: srv.opts.CertificatesToRequest,
		Logger:                srv.opts.Logger,
	}

	if srv.store != nil {
		s.sessions = srv.store.conn()
		peerOpts.SessionManager = s.sessions
	}

	s.peer = auth.NewPeer(peerOpts)
	s.peer.ListenForGeneralMessages(s.onGeneral)

	return s, nil
}

// ID returns the Socket.IO socket id.
func (s *Socket) ID() string {
	return string(s.raw.Id())
}

// IdentityKey returns the client's verified identity key, or nil before the
// client's first signed message.
func (s *Socket) IdentityKey() *ec.PublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.identityKey
}

// On adds a handler for an application event. Several handlers for one event
// run in the order they were added.
//
// Parameters:
// - event: the event name; it must pass the same checks as a received one.
// - h: the handler.
//
// Returns:
//   - ErrNilHandler, or an error wrapping ErrInvalidEventName for a name that
//     can never arrive, such as a reserved one.
func (s *Socket) On(event string, h Handler) error {
	if h == nil {
		return ErrNilHandler
	}

	if err := checkEventName(event); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.handlers[event] = append(s.handlers[event], h)

	return nil
}

// OnDisconnect adds fn to run once when the connection closes, with the
// Socket.IO disconnect reason. A nil fn is ignored.
func (s *Socket) OnDisconnect(fn func(reason string)) {
	if fn == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.onDisconnect = append(s.onDisconnect, fn)
}

// Emit sends one signed event to the client.
//
// Parameters:
// - ctx: bounds the signing and sending; its deadline also bounds a re-handshake.
// - event: the event name.
// - data: the event data, encoded with encoding/json; nil sends no data.
//
// Returns:
//   - ErrNotAuthenticated before the client's first signed message,
//     ErrDisconnected after the connection closed, an envelope error for an
//     invalid event or payload, or the Peer's signing or sending error.
func (s *Socket) Emit(ctx context.Context, event string, data any) error {
	payload, err := encodeEnvelope(event, data, s.server.opts.MaxEventPayloadBytes)
	if err != nil {
		return err
	}

	return s.send(ctx, payload)
}

// Disconnect closes the connection as @bsv/authsocket's
// socket.disconnect(true) does: the client gets a namespace DISCONNECT
// ("io server disconnect"), from which Socket.IO clients do not reconnect,
// then the connection closes after a short grace period.
//
// Notes:
//   - zishang520's Disconnect(true) closes the transport before that packet is
//     written: the client sees a transport close, reconnects, and is dropped
//     again, in a loop. Hence the packet first, then the close.
func (s *Socket) Disconnect() {
	conn := s.raw.Conn()
	s.raw.Disconnect(false)
	time.AfterFunc(dropGrace, func() { conn.Close(false) })
}

// Raw returns the underlying Socket.IO socket, for rooms and the handshake
// request. Events sent with it directly are not signed.
func (s *Socket) Raw() *socket.Socket {
	return s.raw
}

// send signs and sends an encoded payload to the bound identity.
func (s *Socket) send(ctx context.Context, payload []byte) error {
	key := s.IdentityKey()
	if key == nil {
		return ErrNotAuthenticated
	}

	if !s.raw.Connected() {
		return ErrDisconnected
	}

	if err := s.peer.ToPeer(ctx, payload, key, waitMillis(ctx, defaultEmitWait)); err != nil {
		return fmt.Errorf("send on socket %s: %w", s.ID(), err)
	}

	return nil
}

// onGeneral is the Peer's general-message listener: one verified event.
func (s *Socket) onGeneral(_ context.Context, sender *ec.PublicKey, payload []byte) error {
	if err := s.bind(sender); err != nil {
		s.drop(PhaseApplication, "", err)
		return nil
	}

	env, err := decodeEnvelope(payload, s.server.opts.MaxEventPayloadBytes)
	if err != nil {
		s.drop(PhaseApplication, "", err)
		return nil
	}

	for _, h := range s.handlersFor(env.EventName) {
		if err = callSafely(func() { h(env.Data) }); err != nil {
			s.drop(PhaseApplication, env.EventName, err)
			return nil
		}
	}

	return nil
}

// bind binds the connection to sender, or reports that it is bound to
// another identity.
func (s *Socket) bind(sender *ec.PublicKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.identityKey == nil {
		s.identityKey = sender
		return nil
	}

	if !s.identityKey.IsEqual(sender) {
		return ErrIdentityChanged
	}

	return nil
}

// handlersFor returns the handlers for an event.
func (s *Socket) handlersFor(event string) []Handler {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return slices.Clone(s.handlers[event])
}

// drop reports err and disconnects, once.
func (s *Socket) drop(phase ErrorPhase, event string, err error) {
	if !s.dropped.CompareAndSwap(false, true) {
		return
	}

	s.server.reportError(err, ErrorContext{Phase: phase, SocketID: s.ID(), EventName: event})
	s.Disconnect()
}

// watchDisconnect runs handleDisconnect when the connection closes. The
// "disconnect" event does not run on the connection's event queue, so it may
// have fired already; then it runs now.
func (s *Socket) watchDisconnect() {
	_ = s.raw.On("disconnect", s.handleDisconnect)

	if !s.raw.Connected() {
		s.handleDisconnect("transport close")
	}
}

// handleDisconnect releases the connection's sessions, removes it from the
// server, and runs the OnDisconnect functions, once.
func (s *Socket) handleDisconnect(args ...any) {
	reason, _ := firstArg[string](args)

	s.gone.Do(func() {
		if s.sessions != nil {
			s.sessions.release()
		}

		s.server.unregister(s)

		s.mu.RLock()
		fns := slices.Clone(s.onDisconnect)
		s.mu.RUnlock()

		for _, fn := range fns {
			if err := callSafely(func() { fn(reason) }); err != nil {
				s.server.reportError(err, ErrorContext{Phase: PhaseApplication, SocketID: s.ID(), EventName: "disconnect"})
			}
		}
	})
}

// firstArg returns the first event argument as a T.
func firstArg[T any](args []any) (T, bool) {
	var zero T
	if len(args) == 0 {
		return zero, false
	}

	v, ok := args[0].(T)

	return v, ok
}
