package authsocket

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/auth/utils"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/zishang520/socket.io/servers/socket/v3"
	"github.com/zishang520/socket.io/v3/pkg/types"
)

// defaultMaxHTTPBufferSize caps one Socket.IO message: 1 MiB, the socket.io
// default the TypeScript server keeps.
const defaultMaxHTTPBufferSize = 1 << 20

// defaultEmitWait bounds how long an Emit without a context deadline waits
// for a BRC-103 session. Emit normally finds one at once; the wait only
// matters when the peer must handshake again.
const defaultEmitWait = 10 * time.Second

// ServerOptions configures NewServer. Only Wallet is required.
type ServerOptions struct {
	// Wallet signs for the server's identity key. Required.
	Wallet wallet.Interface

	// Path is where the handler is mounted and clients connect. Default DefaultPath.
	Path string

	// CORSOrigin is the allowed Origin for the polling transport. Default "*".
	CORSOrigin string

	// MaxHTTPBufferSize caps one Socket.IO message in bytes. Default 1 MiB, as
	// the TypeScript server. An AuthMessage carries its payload as a number
	// array, up to four bytes per payload byte, so this also bounds events.
	MaxHTTPBufferSize int64

	// MaxEventPayloadBytes caps one {eventName, data} payload, received or
	// emitted. Default DefaultMaxEventPayloadBytes.
	MaxEventPayloadBytes int

	// MaxHandshakesPerConnection caps the BRC-103 handshakes one connection
	// may start before it is dropped. Default 8.
	MaxHandshakesPerConnection int

	// SessionResumeWindow is how long a closed connection's sessions stay
	// resumable by a reconnecting client. Zero means
	// DefaultSessionResumeWindow; a negative value disables resume.
	SessionResumeWindow time.Duration

	// CertificatesToRequest asks each client for certificates during the
	// handshake. A client's messages are rejected until they verify.
	CertificatesToRequest *utils.RequestedCertificateSet

	// OnError receives errors that end a connection. Optional.
	OnError ErrorHandler

	// Logger receives the server's and the BRC-103 Peers' logs. Default: discarded.
	Logger *slog.Logger
}

// Server accepts authenticated Socket.IO connections: the Go side of
// AuthSocketServer in @bsv/authsocket.
type Server struct {
	opts    ServerOptions
	io      *socket.Server
	handler http.Handler
	store   *sessionStore // nil when session resume is disabled

	mu           sync.RWMutex
	sockets      map[string]*Socket
	onConnection []func(*Socket)
	closed       bool
}

// NewServer returns a Server that authenticates with opts.Wallet.
//
// Parameters:
// - opts: the server's options; zero values take the documented defaults.
//
// Returns:
// - The Server, or an error wrapping ErrWalletRequired or ErrInvalidOptions.
//
// Notes:
// - Mount Handler on Path: mux.Handle(srv.Path(), srv.Handler()).
// - Register OnConnection before serving, so no connection goes unhandled.
func NewServer(opts ServerOptions) (*Server, error) {
	resolved, err := opts.withDefaults()
	if err != nil {
		return nil, err
	}

	s := &Server{opts: resolved, sockets: map[string]*Socket{}}
	if resolved.SessionResumeWindow > 0 {
		s.store = newSessionStore(resolved.SessionResumeWindow)
	}

	ioOpts := socket.DefaultServerOptions()
	ioOpts.SetPath(strings.TrimSuffix(resolved.Path, "/"))
	ioOpts.SetMaxHttpBufferSize(resolved.MaxHTTPBufferSize)
	ioOpts.SetCors(&types.Cors{Origin: resolved.CORSOrigin, Methods: []string{http.MethodGet, http.MethodPost}})

	s.io = socket.NewServer(nil, ioOpts)
	if err = s.io.On("connection", s.handleConnection); err != nil {
		return nil, fmt.Errorf("register connection listener: %w", err)
	}

	s.handler = s.io.ServeHandler(nil)

	return s, nil
}

// OnConnection registers fn to run for each new connection, before any of
// its events. Register the connection's handlers with Socket.On inside fn.
//
// Parameters:
// - fn: called once per connection; nil is ignored.
//
// Notes:
//   - fn runs on the connection's event queue: it must not block, or wait for
//     an event from the same connection.
//   - A panic in fn is recovered, reported to OnError, and drops the connection.
func (s *Server) OnConnection(fn func(*Socket)) {
	if fn == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.onConnection = append(s.onConnection, fn)
}

// Handler returns the http.Handler that serves Socket.IO's polling and
// WebSocket transports. Mount it on Path.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Path returns the path to mount Handler on, with a trailing slash.
func (s *Server) Path() string {
	return s.opts.Path
}

// Emit sends one signed event to every authenticated connection.
//
// Parameters:
// - ctx: bounds the signing and sending; its deadline also bounds a re-handshake.
// - event: the event name.
// - data: the event data, encoded with encoding/json; nil sends no data.
//
// Returns:
//   - An error for an invalid event or payload, before anything is sent, or
//     errors.Join of the per-connection failures.
//
// Notes:
// - Each connection gets its own signature, so cost grows with connections.
func (s *Server) Emit(ctx context.Context, event string, data any) error {
	payload, err := encodeEnvelope(event, data, s.opts.MaxEventPayloadBytes)
	if err != nil {
		return err
	}

	var errs []error

	for _, sock := range s.Sockets() {
		if sock.IdentityKey() == nil {
			continue
		}

		if err = sock.send(ctx, payload); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// Sockets returns the open connections, ordered by socket id.
func (s *Server) Sockets() []*Socket {
	s.mu.RLock()
	out := slices.Collect(maps.Values(s.sockets))
	s.mu.RUnlock()

	slices.SortFunc(out, func(a, b *Socket) int { return strings.Compare(a.ID(), b.ID()) })

	return out
}

// Close disconnects every connection and stops accepting new ones.
//
// Returns:
// - Always nil; the signature satisfies io.Closer.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}

	s.closed = true
	s.mu.Unlock()

	s.io.Close(nil)

	return nil
}

// handleConnection is the Socket.IO "connection" listener.
func (s *Server) handleConnection(args ...any) {
	if len(args) == 0 {
		return
	}

	raw, ok := args[0].(*socket.Socket)
	if !ok {
		return
	}

	sock, err := newSocket(s, raw)
	if err != nil {
		s.reportError(err, ErrorContext{Phase: PhaseAuthentication, SocketID: string(raw.Id())})
		raw.Disconnect(true)

		return
	}

	if !s.register(sock) {
		sock.Disconnect()
		return
	}

	sock.watchDisconnect()

	for _, fn := range s.connectionHandlers() {
		if err = callSafely(func() { fn(sock) }); err != nil {
			sock.drop(PhaseApplication, "", err)
			return
		}
	}
}

// register adds sock to the open connections, unless the server is closed.
func (s *Server) register(sock *Socket) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}

	s.sockets[sock.ID()] = sock

	return true
}

// unregister removes sock from the open connections.
func (s *Server) unregister(sock *Socket) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sockets[sock.ID()] == sock {
		delete(s.sockets, sock.ID())
	}
}

// connectionHandlers returns the OnConnection functions.
func (s *Server) connectionHandlers() []func(*Socket) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return slices.Clone(s.onConnection)
}

// reportError logs err and passes it to OnError.
func (s *Server) reportError(err error, ec ErrorContext) {
	s.opts.Logger.Warn("authsocket: connection error",
		slog.String("phase", string(ec.Phase)),
		slog.String("sid", ec.SocketID),
		slog.String("event", ec.EventName),
		slog.Any("error", err))

	if s.opts.OnError != nil {
		_ = callSafely(func() { s.opts.OnError(err, ec) })
	}
}

// withDefaults validates o and fills in its defaults.
func (o ServerOptions) withDefaults() (ServerOptions, error) {
	if o.Wallet == nil {
		return o, ErrWalletRequired
	}

	path, err := resolvePath(o.Path)
	if err != nil {
		return o, err
	}

	o.Path = path

	if o.CORSOrigin == "" {
		o.CORSOrigin = "*"
	}

	if o.MaxHTTPBufferSize < 0 || o.MaxEventPayloadBytes < 0 || o.MaxHandshakesPerConnection < 0 {
		return o, fmt.Errorf("%w: limits must not be negative", ErrInvalidOptions)
	}

	o.MaxHTTPBufferSize = cmp.Or(o.MaxHTTPBufferSize, defaultMaxHTTPBufferSize)
	o.MaxEventPayloadBytes = cmp.Or(o.MaxEventPayloadBytes, DefaultMaxEventPayloadBytes)
	o.MaxHandshakesPerConnection = cmp.Or(o.MaxHandshakesPerConnection, defaultMaxHandshakes)
	o.SessionResumeWindow = cmp.Or(o.SessionResumeWindow, DefaultSessionResumeWindow)
	o.Logger = loggerOrDiscard(o.Logger)

	return o, nil
}

// resolvePath validates a Socket.IO path and gives it a trailing slash.
func resolvePath(path string) (string, error) {
	if path == "" {
		return DefaultPath, nil
	}

	if !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("%w: path %q must start with /", ErrInvalidOptions, path)
	}

	if !strings.HasSuffix(path, "/") {
		path += "/"
	}

	return path, nil
}

// loggerOrDiscard returns l, or a logger that discards everything.
func loggerOrDiscard(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}

	return slog.New(slog.DiscardHandler)
}

// callSafely runs fn, turning a panic into an error wrapping ErrHandlerPanic.
func callSafely(fn func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrHandlerPanic, r)
		}
	}()

	fn()

	return nil
}

// waitMillis converts ctx's deadline, or fallback without one, to the
// millisecond wait the go-sdk Peer takes.
func waitMillis(ctx context.Context, fallback time.Duration) int {
	d := fallback
	if deadline, ok := ctx.Deadline(); ok {
		d = time.Until(deadline)
	}

	return int(max(d, time.Millisecond).Milliseconds())
}
