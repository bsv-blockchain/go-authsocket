package authsocket

import "errors"

// Sentinel errors for the authsocket package. Functions wrap them with
// fmt.Errorf("...: %w", ...), so match them with errors.Is.

// Configuration errors
var (
	// ErrWalletRequired is returned when ServerOptions or ClientOptions has no Wallet.
	ErrWalletRequired = errors.New("wallet is required")

	// ErrInvalidOptions is returned when an option is out of range, such as a
	// negative payload limit or a path that does not start with "/".
	ErrInvalidOptions = errors.New("invalid options")

	// ErrInvalidURL is returned for a server URL that is empty, too long, not
	// absolute, or carries credentials or a fragment.
	ErrInvalidURL = errors.New("invalid server URL")

	// ErrInsecureURL is returned for a cleartext server URL on a host other than
	// exact loopback, or a TLS config that disables certificate verification.
	ErrInsecureURL = errors.New("HTTPS/WSS is required except on exact loopback hosts")

	// ErrNilHandler is returned when On or OnDisconnect is given a nil function.
	ErrNilHandler = errors.New("handler is nil")
)

// Connection state errors
var (
	// ErrNotConnected is returned by Client.Emit before Connect has succeeded.
	ErrNotConnected = errors.New("not connected")

	// ErrAlreadyConnected is returned by Client.Connect while a connection is open.
	ErrAlreadyConnected = errors.New("already connected")

	// ErrDisconnected is returned when the socket.io connection has closed.
	ErrDisconnected = errors.New("socket is disconnected")

	// ErrClosed is returned by a Client or Server after Close.
	ErrClosed = errors.New("closed")

	// ErrNotAuthenticated is returned by Socket.Emit before the client has sent
	// its first signed message, so the socket has no identity to sign to.
	ErrNotAuthenticated = errors.New("socket has not authenticated")

	// ErrConnectFailed is returned when the socket.io connection cannot be opened.
	ErrConnectFailed = errors.New("connect failed")

	// ErrConnectTimeout is returned when the connection or its BRC-103 handshake
	// does not complete within the connect timeout.
	ErrConnectTimeout = errors.New("connect timed out")
)

// Envelope errors
var (
	// ErrInvalidEventName is returned for an event name that is empty, over
	// MaxEventNameBytes, reserved, not valid UTF-8, or that contains control or
	// bidirectional formatting characters.
	ErrInvalidEventName = errors.New("invalid event name")

	// ErrPayloadTooLarge is returned when an encoded event, or the size estimate
	// the TypeScript packages apply to it, exceeds the payload limit.
	ErrPayloadTooLarge = errors.New("event payload too large")

	// ErrInvalidEnvelope is returned for an event payload that is not the
	// UTF-8 JSON object {"eventName", "data"?} within the structural limits.
	ErrInvalidEnvelope = errors.New("invalid event envelope")
)

// Authentication errors
var (
	// ErrInvalidAuthMessage is returned when an authMessage frame does not
	// decode as a BRC-103 AuthMessage.
	ErrInvalidAuthMessage = errors.New("invalid authMessage")

	// ErrTooManyHandshakes is returned when one connection starts more
	// handshakes than its cap allows.
	ErrTooManyHandshakes = errors.New("too many handshakes on one connection")

	// ErrServerIdentityMismatch is returned when the server authenticates with
	// an identity other than ClientOptions.ExpectedServerIdentityKey.
	ErrServerIdentityMismatch = errors.New("authenticated server identity does not match the configured pin")

	// ErrIdentityChanged is returned when the authenticated peer identity
	// changes during a connection.
	ErrIdentityChanged = errors.New("authenticated identity changed during the connection")

	// ErrHandlerPanic is reported when an event handler panics. The panic is
	// recovered and the connection is dropped.
	ErrHandlerPanic = errors.New("event handler panicked")
)
