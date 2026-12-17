package authsocket

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth"
	"github.com/bsv-blockchain/go-sdk/auth/utils"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	engine "github.com/zishang520/socket.io/clients/engine/v3"
	client "github.com/zishang520/socket.io/clients/socket/v3"
	"github.com/zishang520/socket.io/v3/pkg/types"
)

const (
	// DefaultConnectTimeout bounds Connect: the dial, the Socket.IO connect
	// and the BRC-103 handshake together. 20 seconds, the socket.io-client default.
	DefaultConnectTimeout = 20 * time.Second

	// maxURLLength caps a server URL, as validateSocketUrl in
	// @bsv/authsocket-client does.
	maxURLLength = 2048

	// openPoll is how often Connect checks a dial for a missed open event.
	openPoll = 10 * time.Millisecond

	// missedOpenGrace is how long the engine may report itself open before
	// Connect concludes that its Manager missed the open event and redials.
	// The event follows the state change at once when it is not missed.
	missedOpenGrace = 100 * time.Millisecond

	// maxDials is how many times Connect dials before it gives up.
	maxDials = 3
)

// ClientOptions configures NewClient. Only Wallet is required.
type ClientOptions struct {
	// Wallet signs for the client's identity key. Required.
	Wallet wallet.Interface

	// ExpectedServerIdentityKey pins the server's identity: Connect fails with
	// ErrServerIdentityMismatch when the server authenticates as anyone else.
	ExpectedServerIdentityKey *ec.PublicKey

	// MaxEventPayloadBytes caps one {eventName, data} payload, received or
	// emitted. Default DefaultMaxEventPayloadBytes.
	MaxEventPayloadBytes int

	// RequestedCertificates asks the server for certificates during the
	// handshake. Connect fails unless certificates that verify arrive with the
	// server's handshake.
	RequestedCertificates *utils.RequestedCertificateSet

	// OnError receives errors that end an established connection. Errors that
	// Connect or Emit return are not also sent here. Optional.
	OnError ErrorHandler

	// ConnectTimeout bounds Connect. Default DefaultConnectTimeout.
	ConnectTimeout time.Duration

	// Path is the server's Socket.IO path. Default DefaultPath.
	Path string

	// TLSConfig customizes TLS, for example with a private root CA. It may not
	// disable certificate verification.
	TLSConfig *tls.Config

	// Logger receives the client's and the BRC-103 Peer's logs. Default: discarded.
	Logger *slog.Logger
}

// Client is an authenticated Socket.IO connection to a server: the Go side
// of AuthSocketClient in @bsv/authsocket-client.
//
// Unlike socket.io-client, a Client does not reconnect by itself. After a
// disconnect, call Connect again; handlers registered with On and
// OnDisconnect carry over, and the new connection runs a fresh handshake.
type Client struct {
	url  string
	opts ClientOptions

	mu           sync.RWMutex
	handlers     map[string][]Handler
	onDisconnect []func(reason string)
	conn         *clientConn
	closed       bool
}

// NewClient returns a Client for serverURL. It does not connect.
//
// Parameters:
//   - serverURL: the server's absolute URL. https and wss are accepted
//     anywhere; http and ws only on the exact loopback hosts localhost,
//     127.0.0.1 and [::1]. The URL's path selects the Socket.IO namespace.
//   - opts: the client's options; zero values take the documented defaults.
//
// Returns:
//   - The Client, or an error wrapping ErrWalletRequired, ErrInvalidURL,
//     ErrInsecureURL or ErrInvalidOptions.
func NewClient(serverURL string, opts ClientOptions) (*Client, error) {
	resolved, err := opts.withDefaults()
	if err != nil {
		return nil, err
	}

	u, err := validateURL(serverURL)
	if err != nil {
		return nil, err
	}

	return &Client{url: u, opts: resolved, handlers: map[string][]Handler{}}, nil
}

// Connect opens the connection and runs the BRC-103 handshake.
//
// This function performs the following steps:
// - Dials the server over WebSocket, redialing if the engine.io handshake is missed
// - Waits for the Socket.IO CONNECT
// - Runs the BRC-103 handshake and checks the pinned server identity, if any
// - Checks that requested certificates, if any, authenticated the session
//
// Parameters:
// - ctx: bounds the whole connect, together with ConnectTimeout.
//
// Returns:
//   - nil once both sides have authenticated each other; otherwise ErrClosed,
//     ErrAlreadyConnected, or an error wrapping ErrConnectFailed,
//     ErrConnectTimeout, ErrServerIdentityMismatch or ErrDisconnected.
//
// Side Effects:
// - On failure, the connection is closed.
func (c *Client) Connect(ctx context.Context) error {
	cc, err := c.startConn()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, c.opts.ConnectTimeout)
	defer cancel()

	if err = cc.open(ctx); err == nil {
		err = cc.authenticate(ctx)
	}

	if err != nil {
		cc.close()

		if !errors.Is(err, ErrConnectFailed) && !errors.Is(err, ErrConnectTimeout) {
			err = fmt.Errorf("%w: %w", ErrConnectFailed, err)
		}

		return err
	}

	cc.ready.Store(true)

	// If the connection closed before ready was set, its disconnect listener
	// fired nothing; take ready back and report the failure here. If the
	// listener saw ready, it reported the disconnect itself.
	if cc.isDown() && cc.ready.CompareAndSwap(true, false) {
		return cc.failure()
	}

	return nil
}

// On adds a handler for an application event from the server. Several
// handlers for one event run in the order they were added.
//
// Parameters:
// - event: the event name; it must pass the same checks as a received one.
// - h: the handler.
//
// Returns:
//   - ErrNilHandler, or an error wrapping ErrInvalidEventName for a name that
//     can never arrive, such as a reserved one.
func (c *Client) On(event string, h Handler) error {
	if h == nil {
		return ErrNilHandler
	}

	if err := checkEventName(event); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.handlers[event] = append(c.handlers[event], h)

	return nil
}

// OnDisconnect adds fn to run when an established connection closes, with
// the Socket.IO disconnect reason. A nil fn is ignored.
func (c *Client) OnDisconnect(fn func(reason string)) {
	if fn == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.onDisconnect = append(c.onDisconnect, fn)
}

// Emit sends one signed event to the server and returns once it is sent.
//
// Parameters:
// - ctx: bounds the signing and sending.
// - event: the event name.
// - data: the event data, encoded with encoding/json; nil sends no data.
//
// Returns:
//   - ErrClosed, ErrNotConnected, ErrDisconnected, an envelope error for an
//     invalid event or payload, or the Peer's signing or sending error.
func (c *Client) Emit(ctx context.Context, event string, data any) error {
	cc, err := c.readyConn()
	if err != nil {
		return err
	}

	payload, err := encodeEnvelope(event, data, c.opts.MaxEventPayloadBytes)
	if err != nil {
		return err
	}

	if err = cc.peer.ToPeer(ctx, payload, cc.server(), waitMillis(ctx, defaultEmitWait)); err != nil {
		return fmt.Errorf("send %q: %w", event, err)
	}

	return nil
}

// ServerIdentityKey returns the server's verified identity key while
// connected, and nil otherwise.
func (c *Client) ServerIdentityKey() *ec.PublicKey {
	cc, err := c.readyConn()
	if err != nil {
		return nil
	}

	return cc.server()
}

// ID returns the Socket.IO socket id while connected, and "" otherwise.
func (c *Client) ID() string {
	cc, err := c.readyConn()
	if err != nil {
		return ""
	}

	return cc.sock.Id()
}

// Connected reports whether Connect has succeeded and the connection is
// still open.
func (c *Client) Connected() bool {
	_, err := c.readyConn()
	return err == nil
}

// Close closes the connection, if any; the Client cannot connect again.
//
// Returns:
// - Always nil; the signature satisfies io.Closer.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	cc := c.conn
	c.mu.Unlock()

	if cc != nil {
		cc.close()
	}

	return nil
}

// startConn creates the connection Connect opens.
func (c *Client) startConn() (*clientConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, ErrClosed
	}

	if c.conn != nil && !c.conn.isDown() {
		return nil, ErrAlreadyConnected
	}

	cc, err := newClientConn(c)
	if err != nil {
		return nil, err
	}

	c.conn = cc

	return cc, nil
}

// readyConn returns the established connection.
func (c *Client) readyConn() (*clientConn, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	switch {
	case c.closed:
		return nil, ErrClosed
	case c.conn == nil:
		return nil, ErrNotConnected
	case !c.conn.ready.Load():
		return nil, ErrDisconnected
	default:
		return c.conn, nil
	}
}

// dispatch runs the handlers for one event.
func (c *Client) dispatch(env envelope) error {
	c.mu.RLock()
	hs := slices.Clone(c.handlers[env.EventName])
	c.mu.RUnlock()

	for _, h := range hs {
		if err := callSafely(func() { h(env.Data) }); err != nil {
			return err
		}
	}

	return nil
}

// fireDisconnect runs the OnDisconnect functions.
func (c *Client) fireDisconnect(reason string) {
	c.mu.RLock()
	fns := slices.Clone(c.onDisconnect)
	c.mu.RUnlock()

	for _, fn := range fns {
		if err := callSafely(func() { fn(reason) }); err != nil {
			c.reportError(err, ErrorContext{Phase: PhaseApplication, EventName: "disconnect"})
		}
	}
}

// reportError logs err and passes it to OnError.
func (c *Client) reportError(err error, ec ErrorContext) {
	c.opts.Logger.Warn("authsocket: connection error",
		slog.String("phase", string(ec.Phase)),
		slog.String("sid", ec.SocketID),
		slog.String("event", ec.EventName),
		slog.Any("error", err))

	if c.opts.OnError != nil {
		_ = callSafely(func() { c.opts.OnError(err, ec) })
	}
}

// withDefaults validates o and fills in its defaults.
func (o ClientOptions) withDefaults() (ClientOptions, error) {
	if o.Wallet == nil {
		return o, ErrWalletRequired
	}

	if o.MaxEventPayloadBytes < 0 || o.ConnectTimeout < 0 {
		return o, fmt.Errorf("%w: limits must not be negative", ErrInvalidOptions)
	}

	if o.TLSConfig != nil && o.TLSConfig.InsecureSkipVerify {
		return o, fmt.Errorf("%w: TLS certificate verification cannot be disabled", ErrInsecureURL)
	}

	path, err := resolvePath(o.Path)
	if err != nil {
		return o, err
	}

	o.Path = path
	o.MaxEventPayloadBytes = cmp.Or(o.MaxEventPayloadBytes, DefaultMaxEventPayloadBytes)
	o.ConnectTimeout = cmp.Or(o.ConnectTimeout, DefaultConnectTimeout)
	o.Logger = loggerOrDiscard(o.Logger)

	return o, nil
}

// validateURL applies validateSocketUrl from @bsv/authsocket-client: a
// bounded absolute URL, without credentials or a fragment, over TLS unless
// the host is exactly loopback.
func validateURL(raw string) (string, error) {
	if raw == "" || len(raw) > maxURLLength {
		return "", fmt.Errorf("%w: must be 1 to %d characters", ErrInvalidURL, maxURLLength)
	}

	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("%w: must be an absolute URL", ErrInvalidURL)
	}

	if u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("%w: must not contain credentials or a fragment", ErrInvalidURL)
	}

	if !isSecureOrLoopback(u) {
		return "", fmt.Errorf("%w: %s://%s", ErrInsecureURL, u.Scheme, u.Host)
	}

	return u.String(), nil
}

// isSecureOrLoopback reports a TLS scheme, or a cleartext one to an exact
// loopback host.
func isSecureOrLoopback(u *url.URL) bool {
	switch u.Scheme {
	case "https", "wss":
		return true
	case "http", "ws":
		return isLoopbackHost(u.Hostname())
	default:
		return false
	}
}

// isLoopbackHost reports the exact loopback host names validateSocketUrl
// allows cleartext to.
func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// clientConn is one connection of a Client: a Socket.IO socket and the
// BRC-103 Peer that runs over it.
type clientConn struct {
	client *Client
	sock   *client.Socket
	peer   *auth.Peer
	tr     *Transport

	mu        sync.Mutex
	serverKey *ec.PublicKey
	err       error // why the connection ended

	ready    atomic.Bool // Connect succeeded and the connection is open
	down     chan struct{}
	downOnce sync.Once
}

// newClientConn builds a connection that has not started connecting.
func newClientConn(c *Client) (*clientConn, error) {
	opts := client.DefaultOptions()
	opts.SetAutoConnect(false)
	opts.SetReconnection(false)
	opts.SetForceNew(true) // the client otherwise shares one Manager per URL
	opts.SetPath(strings.TrimSuffix(c.opts.Path, "/"))
	// WebSocket only: the zishang520 polling client loses its connect or its
	// first packets in roughly one dial in five.
	opts.SetTransports(types.NewSet[engine.TransportCtor](&engine.WebSocketBuilder{}))

	if c.opts.TLSConfig != nil {
		opts.SetTLSClientConfig(c.opts.TLSConfig.Clone())
	}

	sock, err := client.Connect(c.url, opts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConnectFailed, err)
	}

	cc := &clientConn{client: c, sock: sock, down: make(chan struct{})}
	cc.tr = NewTransport(sock.Emit, cc.onTransportError)

	if err = sock.On(AuthMessageEvent, cc.tr.Receive); err != nil {
		return nil, fmt.Errorf("register %s listener: %w", AuthMessageEvent, err)
	}

	if err = sock.On("disconnect", cc.handleDisconnect); err != nil {
		return nil, fmt.Errorf("register disconnect listener: %w", err)
	}

	cc.peer = auth.NewPeer(&auth.PeerOptions{
		Wallet:                c.opts.Wallet,
		Transport:             cc.tr,
		CertificatesToRequest: c.opts.RequestedCertificates,
		Logger:                c.opts.Logger,
	})
	cc.peer.ListenForGeneralMessages(cc.onGeneral)

	return cc, nil
}

// open dials and waits for the Socket.IO CONNECT.
func (cc *clientConn) open(ctx context.Context) error {
	connected := make(chan struct{})
	refused := make(chan error, 1)

	var once sync.Once

	if err := cc.sock.On("connect", func(...any) { once.Do(func() { close(connected) }) }); err != nil {
		return fmt.Errorf("register connect listener: %w", err)
	}

	if err := cc.sock.On("connect_error", func(args ...any) {
		select {
		case refused <- fmt.Errorf("%w: %v", ErrConnectFailed, args):
		default:
		}
	}); err != nil {
		return fmt.Errorf("register connect_error listener: %w", err)
	}

	if err := cc.dial(ctx); err != nil {
		return err
	}

	select {
	case <-connected:
		return nil
	case err := <-refused:
		return err
	case <-ctx.Done():
		return contextError(ctx)
	}
}

// dial opens the connection's Manager and sends the Socket.IO CONNECT once,
// redialing if the client misses the server's engine.io handshake.
//
// It works around two races in the zishang520 client, both of which happen
// when the WebSocket reader goroutine handles the server's OPEN packet early:
//
//   - Manager.Open dials, which starts the reader, and only then subscribes
//     to the engine's open event. An OPEN handled in between is dropped, the
//     client never sends CONNECT, and the dial hangs.
//   - Socket.Connect subscribes to the Manager's open event, opens the
//     Manager, then sends CONNECT itself if the Manager is already open. If
//     the reader opens it in between, CONNECT goes out twice, and the server
//     closes the connection on the second ("invalid state").
//
// So dial opens the Manager itself and waits for it, redialing if it stays
// closed. Socket.Connect then finds it open and sends CONNECT once.
func (cc *clientConn) dial(ctx context.Context) error {
	for attempt := 1; attempt <= maxDials; attempt++ {
		opened, err := cc.openManager(ctx)
		if err != nil {
			return err
		}

		if opened {
			cc.sock.Connect()
			return nil
		}

		cc.client.opts.Logger.Debug("authsocket: missed the engine.io open; redialing", slog.Int("attempt", attempt))

		// Closes the Manager, so a late OPEN cannot reach it. A socket that
		// never connected emits no disconnect event.
		cc.sock.Disconnect()
	}

	return fmt.Errorf("%w: missed the engine.io handshake on %d dials", ErrConnectFailed, maxDials)
}

// openManager opens the connection's Manager and waits for its open event.
// It reports false when the engine opened but the Manager missed the event,
// so the caller can redial; a slow handshake is waited for until ctx ends.
//
// Manager.Open dials synchronously and takes no context, so it runs aside and
// ctx can end the wait. A dial abandoned that way keeps its goroutine until
// the server answers or closes the connection; the engine it opens is then
// closed at once.
func (cc *clientConn) openManager(ctx context.Context) (bool, error) {
	opened, returned := cc.startOpen()

	ticker := time.NewTicker(openPoll)
	defer ticker.Stop()

	var watch dialWatch

	for {
		select {
		case err := <-opened:
			return openResult(err)
		case <-returned:
			watch.dialed, returned = true, nil
		case now := <-ticker.C:
			if done, err := cc.checkDial(&watch, now); done {
				return false, err
			}
		case <-ctx.Done():
			return false, contextError(ctx)
		}
	}
}

// startOpen runs Manager.Open aside. The first channel gets the Manager's
// open result, if it reports one; the second closes when Open returns.
func (cc *clientConn) startOpen() (<-chan error, <-chan struct{}) {
	opened := make(chan error, 1)
	returned := make(chan struct{})

	go func() {
		defer close(returned)

		cc.sock.Io().Open(func(err error) {
			select {
			case opened <- err:
			default:
			}
		})

		// Connect gave up while Open was dialing: close what it opened.
		if e := cc.sock.Io().Engine(); e != nil && cc.isDown() {
			e.Close()
		}
	}()

	return opened, returned
}

// openResult turns the Manager's open result into openManager's.
func openResult(err error) (bool, error) {
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrConnectFailed, err)
	}

	return true, nil
}

// dialWatch tracks one dial between ticks.
type dialWatch struct {
	dialed    bool      // Manager.Open has returned
	openSince time.Time // when the engine was first seen open
}

// checkDial inspects a dial that has not reported open yet. It reports done
// with an error when the dial failed, and done without one when the engine
// opened but the Manager missed the event for missedOpenGrace.
//
// The engine reports a failed dial before the Manager subscribes to it, so
// the failure shows only as the engine's closed state.
func (cc *clientConn) checkDial(w *dialWatch, now time.Time) (bool, error) {
	e := cc.sock.Io().Engine()
	if !w.dialed || e == nil {
		return false, nil
	}

	switch e.ReadyState() {
	case engine.SocketStateClosed:
		return true, fmt.Errorf("%w: the server refused or dropped the WebSocket connection", ErrConnectFailed)
	case engine.SocketStateOpen:
		if w.openSince.IsZero() {
			w.openSince = now
		}

		return now.Sub(w.openSince) >= missedOpenGrace, nil
	case engine.SocketStateOpening, engine.SocketStateClosing:
		return false, nil
	default:
		return false, nil
	}
}

// authenticate runs the BRC-103 handshake and checks the identity and the
// certificates it authenticated.
func (cc *clientConn) authenticate(ctx context.Context) error {
	hsCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// A connection that fails mid-handshake ends the wait at once, with the
	// reason, instead of at the timeout.
	go func() {
		select {
		case <-cc.down:
			cancel()
		case <-hsCtx.Done():
		}
	}()

	pin := cc.client.opts.ExpectedServerIdentityKey

	session, err := cc.peer.GetAuthenticatedSession(hsCtx, pin, waitMillis(hsCtx, cc.client.opts.ConnectTimeout))
	if err != nil {
		return cc.cause(ctx, err)
	}

	return cc.verifySession(session)
}

// verifySession checks the session the handshake produced, once the frame
// that completed it has been handled: the server identity must match the pin,
// and requested certificates must have authenticated the session. A responder
// sends its certificates with its handshake, so none will follow.
func (cc *clientConn) verifySession(session *auth.PeerSession) error {
	var (
		key           *ec.PublicKey
		authenticated bool
	)

	cc.tr.idle(func() { key, authenticated = session.PeerIdentityKey, session.IsAuthenticated })

	if err := cc.checkServer(key); err != nil {
		return err
	}

	if !authenticated {
		return fmt.Errorf("%w: the server's handshake did not carry the requested certificates", ErrConnectFailed)
	}

	return nil
}

// onGeneral is the Peer's general-message listener: one verified event.
func (cc *clientConn) onGeneral(_ context.Context, sender *ec.PublicKey, payload []byte) error {
	if err := cc.checkServer(sender); err != nil {
		cc.fail(PhaseApplication, "", err)
		return nil
	}

	env, err := decodeEnvelope(payload, cc.client.opts.MaxEventPayloadBytes)
	if err != nil {
		cc.fail(PhaseApplication, "", err)
		return nil
	}

	if err = cc.client.dispatch(env); err != nil {
		cc.fail(PhaseApplication, env.EventName, err)
	}

	return nil
}

// onTransportError ends the connection on a frame the Transport or Peer
// rejected. A session bound to another identity is the server's identity
// changing, or not matching the pin.
func (cc *clientConn) onTransportError(err error) {
	if errors.Is(err, auth.ErrSessionPeerMismatch) {
		if cc.client.opts.ExpectedServerIdentityKey != nil {
			err = fmt.Errorf("%w: %w", ErrServerIdentityMismatch, err)
		} else {
			err = fmt.Errorf("%w: %w", ErrIdentityChanged, err)
		}
	}

	cc.fail(PhaseAuthentication, "", err)
}

// checkServer binds the connection to the server identity key, or reports
// that the key does not match the pin or the identity already bound.
func (cc *clientConn) checkServer(key *ec.PublicKey) error {
	if pin := cc.client.opts.ExpectedServerIdentityKey; pin != nil && !pin.IsEqual(key) {
		return ErrServerIdentityMismatch
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()

	if cc.serverKey == nil {
		cc.serverKey = key
		return nil
	}

	if !cc.serverKey.IsEqual(key) {
		return ErrIdentityChanged
	}

	return nil
}

// server returns the bound server identity key.
func (cc *clientConn) server() *ec.PublicKey {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	return cc.serverKey
}

// fail records why the connection ended, reports it once the connection was
// established, and closes it. Only the first failure counts.
func (cc *clientConn) fail(phase ErrorPhase, event string, err error) {
	cc.mu.Lock()
	if cc.err != nil {
		cc.mu.Unlock()
		return
	}

	cc.err = err
	cc.mu.Unlock()

	if cc.ready.Load() {
		cc.client.reportError(err, ErrorContext{Phase: phase, SocketID: cc.sock.Id(), EventName: event})
	}

	cc.close()
}

// failure returns why the connection ended.
func (cc *clientConn) failure() error {
	cc.mu.Lock()
	defer cc.mu.Unlock()

	if cc.err == nil {
		return ErrDisconnected
	}

	return cc.err
}

// cause explains a failed handshake: the connection's failure if it ended,
// the context's if it expired, or the Peer's error.
func (cc *clientConn) cause(ctx context.Context, err error) error {
	switch {
	case cc.isDown():
		return cc.failure()
	case ctx.Err() != nil:
		return contextError(ctx)
	default:
		return fmt.Errorf("%w: handshake: %w", ErrConnectFailed, err)
	}
}

// handleDisconnect is the socket's "disconnect" listener.
func (cc *clientConn) handleDisconnect(args ...any) {
	reason, _ := firstArg[string](args)

	cc.mu.Lock()
	if cc.err == nil {
		cc.err = fmt.Errorf("%w: %s", ErrDisconnected, reason)
	}
	cc.mu.Unlock()

	// Down before ready is cleared, so a Connect that sets ready concurrently
	// sees the connection down and reports it.
	cc.markDown()

	if cc.ready.Swap(false) {
		cc.client.fireDisconnect(reason)
	}
}

// close disconnects the socket and marks the connection down.
func (cc *clientConn) close() {
	cc.sock.Disconnect()
	cc.markDown()
}

// markDown records that the connection has ended.
func (cc *clientConn) markDown() {
	cc.downOnce.Do(func() { close(cc.down) })
}

// isDown reports whether the connection has ended.
func (cc *clientConn) isDown() bool {
	select {
	case <-cc.down:
		return true
	default:
		return false
	}
}

// contextError explains an expired context: ErrConnectTimeout at its
// deadline, the cancellation otherwise.
func contextError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrConnectTimeout, ctx.Err())
	}

	return fmt.Errorf("%w: %w", ErrConnectFailed, ctx.Err())
}
