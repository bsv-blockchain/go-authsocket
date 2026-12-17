package authsocket

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/bsv-blockchain/go-sdk/auth"
)

// defaultMaxHandshakes caps the handshakes one connection may start. Each
// costs the receiver a signature and leaves a session in the connection's
// Peer, and an initialRequest is unsigned, so without a cap one socket could
// make the receiver sign and keep sessions without end. A peer re-handshakes
// only when it has lost its session, which a handful covers.
const defaultMaxHandshakes = 8

// EmitFunc sends one Socket.IO event: the Emit method of a zishang520 server
// or client socket.
type EmitFunc func(event string, args ...any) error

// Transport is a go-sdk auth.Transport over one Socket.IO connection, the Go
// side of SocketServerTransport in @bsv/authsocket and SocketClientTransport
// in @bsv/authsocket-client. AuthMessages travel as JSON objects on the
// AuthMessageEvent event, with byte fields as number arrays.
//
// Server and Client build their own; use NewTransport to drive an auth.Peer
// over a socket directly.
type Transport struct {
	emit          EmitFunc
	onError       func(error)
	maxHandshakes int64

	mu     sync.RWMutex
	onData func(context.Context, *auth.AuthMessage) error

	// recvMu is held while a frame is handled, so idle can wait for the
	// handling of a frame to finish, replies it sends included.
	recvMu sync.Mutex

	handshakes atomic.Int64
	failed     atomic.Bool
}

var _ auth.Transport = (*Transport)(nil)

// NewTransport returns a Transport that sends with emit.
//
// Parameters:
//   - emit: sends one Socket.IO event, typically a socket's Emit method.
//   - onError: called once, with the first frame that fails to decode or that
//     the Peer rejects; the caller should then drop the connection. May be nil.
//
// Returns:
//   - A Transport whose Receive method must be registered as the socket's
//     AuthMessageEvent listener.
//
// Notes:
//   - After the first failure the Transport ignores every later frame, as the
//     TypeScript transports do, so a dropped connection cannot keep the Peer busy.
//   - A connection may start at most 8 handshakes; the next initialRequest fails
//     with ErrTooManyHandshakes.
func NewTransport(emit EmitFunc, onError func(error)) *Transport {
	return &Transport{emit: emit, onError: onError, maxHandshakes: defaultMaxHandshakes}
}

// Send implements auth.Transport: it emits m as a JSON object on
// AuthMessageEvent.
//
// Parameters:
// - ctx: unused; Socket.IO emits do not block.
// - m: the message to send.
//
// Returns:
// - An error if m cannot be encoded or the socket refuses the emit.
//
// Notes:
//   - m goes out as a map, not as raw bytes: the Socket.IO parser would send a
//     []byte as a binary attachment, which the TypeScript transports do not
//     accept as an AuthMessage.
//   - go-sdk writes requestedCertificates on every message, the TypeScript SDK
//     only on handshake and certificate messages; general messages drop it.
func (t *Transport) Send(_ context.Context, m *auth.AuthMessage) error {
	obj, err := authMessageObject(m)
	if err != nil {
		return err
	}

	if err = t.emit(AuthMessageEvent, obj); err != nil {
		return fmt.Errorf("emit %s: %w", AuthMessageEvent, err)
	}

	return nil
}

// OnData implements auth.Transport: it registers the Peer's message handler.
// auth.NewPeer calls it once.
//
// Parameters:
// - cb: the handler; must not be nil.
//
// Returns:
// - ErrNilHandler when cb is nil.
func (t *Transport) OnData(cb func(context.Context, *auth.AuthMessage) error) error {
	if cb == nil {
		return ErrNilHandler
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.onData = cb

	return nil
}

// GetRegisteredOnData implements auth.Transport: it returns the handler set
// by OnData.
//
// Returns:
// - The handler, or ErrNilHandler before OnData.
func (t *Transport) GetRegisteredOnData() (func(context.Context, *auth.AuthMessage) error, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if t.onData == nil {
		return nil, ErrNilHandler
	}

	return t.onData, nil
}

// Receive is the AuthMessageEvent listener: it decodes one frame and hands it
// to the Peer.
//
// Parameters:
// - args: the event's arguments; the first must be the AuthMessage object.
//
// Side Effects:
//   - Runs the Peer's handling of the frame, which may send a reply and run
//     general-message listeners.
//   - Calls onError, once, when the frame is malformed, exceeds the handshake
//     cap, or is rejected by the Peer.
func (t *Transport) Receive(args ...any) {
	if t.failed.Load() {
		return
	}

	t.recvMu.Lock()
	defer t.recvMu.Unlock()

	m, err := decodeAuthMessage(args)
	if err != nil {
		t.fail(err)
		return
	}

	if m.MessageType == auth.MessageTypeInitialRequest && t.handshakes.Add(1) > t.maxHandshakes {
		t.fail(fmt.Errorf("%w: more than %d", ErrTooManyHandshakes, t.maxHandshakes))
		return
	}

	cb, err := t.GetRegisteredOnData()
	if err != nil {
		t.fail(err)
		return
	}

	if err = cb(context.Background(), m); err != nil {
		t.fail(err)
	}
}

// idle runs fn while no frame is being handled. A frame that unblocks a
// waiter, such as the initialResponse a handshake waits for, is still being
// handled when the waiter wakes; idle lets the waiter read the session that
// handling updated, after any reply it sends, such as a certificate response.
func (t *Transport) idle(fn func()) {
	t.recvMu.Lock()
	defer t.recvMu.Unlock()

	fn()
}

// fail reports the first failure and stops the Transport.
func (t *Transport) fail(err error) {
	if !t.failed.CompareAndSwap(false, true) {
		return
	}

	if t.onError != nil {
		t.onError(err)
	}
}

// authMessageObject converts m to the JSON object form it takes on the wire.
func authMessageObject(m *auth.AuthMessage) (map[string]any, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("%w: encode: %w", ErrInvalidAuthMessage, err)
	}

	var obj map[string]any
	if err = json.Unmarshal(b, &obj); err != nil {
		return nil, fmt.Errorf("%w: encode: %w", ErrInvalidAuthMessage, err)
	}

	if m.MessageType == auth.MessageTypeGeneral {
		delete(obj, "requestedCertificates")
	}

	return obj, nil
}

// decodeAuthMessage decodes the first event argument as an AuthMessage. The
// Socket.IO parser hands JSON over as map[string]any; it is round-tripped
// through AuthMessage's own JSON decoding, which knows the number[] byte
// fields.
func decodeAuthMessage(args []any) (*auth.AuthMessage, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("%w: empty frame", ErrInvalidAuthMessage)
	}

	if _, ok := args[0].(map[string]any); !ok {
		return nil, fmt.Errorf("%w: frame is %T, not an object", ErrInvalidAuthMessage, args[0])
	}

	b, err := json.Marshal(args[0])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAuthMessage, err)
	}

	var m auth.AuthMessage
	if err = json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAuthMessage, err)
	}

	return &m, nil
}
