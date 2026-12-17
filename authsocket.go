// Package authsocket provides mutually authenticated Socket.IO connections
// for BSV services, wire-compatible with the TypeScript @bsv/authsocket
// server and @bsv/authsocket-client.
//
// Every frame on the connection is a BRC-103 AuthMessage, carried on the
// Socket.IO event "authMessage". A connection starts with a handshake
// (initialRequest, then initialResponse) in which each side signs the other's
// nonce with its identity key. After that, each application event is a signed
// "general" AuthMessage whose payload is the UTF-8 JSON object
// {"eventName": name, "data": value}. Neither side trusts an event until the
// other's signature over it has verified.
//
// Key features include:
// - Server: an http.Handler that accepts @bsv/authsocket-client and Go clients
// - Client: dials @bsv/authsocket and Go servers, with optional identity pinning
// - Identity binding: a connection is bound to the first identity that signs on it
// - Limits: event-name, payload, depth and node limits that match the TypeScript packages
// - Session resume: a reconnecting client keeps its BRC-103 session for a window
//
// The package is built on github.com/bsv-blockchain/go-sdk/auth for BRC-103
// and github.com/zishang520/socket.io for Socket.IO v4 (Engine.IO v4).
//
// Usage examples:
//
//	srv, err := authsocket.NewServer(authsocket.ServerOptions{Wallet: serverWallet})
//	srv.OnConnection(func(s *authsocket.Socket) {
//		_ = s.On("ping", func(data json.RawMessage) {
//			_ = s.Emit(context.Background(), "pong", data)
//		})
//	})
//	http.Handle(srv.Path(), srv.Handler())
//
//	c, err := authsocket.NewClient("https://example.com", authsocket.ClientOptions{Wallet: clientWallet})
//	_ = c.On("pong", func(data json.RawMessage) { fmt.Println(string(data)) })
//	err = c.Connect(ctx) // returns once both sides have authenticated
//	err = c.Emit(ctx, "ping", map[string]any{"n": 1})
//
// Important notes:
//   - Byte slices inside event data marshal as base64 with encoding/json; use
//     Bytes for the number[] form the TypeScript packages expect.
//   - Handlers run on the connection's event queue, one at a time. A handler
//     that blocks delays every later event on that connection.
//   - The server accepts the main namespace "/" only.
//
// This package is part of the bsv-blockchain Go SDK ecosystem.
package authsocket

import "encoding/json"

// Protocol constants shared with the TypeScript packages.
const (
	// AuthMessageEvent is the Socket.IO event that carries BRC-103 AuthMessages.
	AuthMessageEvent = "authMessage"

	// DefaultPath is where Socket.IO clients connect by default; mount
	// Server.Handler on it.
	DefaultPath = "/socket.io/"

	// DefaultMaxEventPayloadBytes caps one encoded {eventName, data} payload:
	// 1 MiB, the TypeScript default.
	DefaultMaxEventPayloadBytes = 1 << 20

	// MaxEventNameBytes caps an event name in UTF-8 bytes.
	MaxEventNameBytes = 256
)

// Handler receives the data of one application event.
//
// Parameters:
// - data: the event's "data" value as raw JSON; nil when the event carried no data.
//
// Notes:
// - Decode data with json.Unmarshal. A JSON number array decodes into Bytes.
type Handler func(data json.RawMessage)

// ErrorPhase names the stage of a connection at which an error occurred.
type ErrorPhase string

// Error phases, matching the phases @bsv/authsocket-client reports.
const (
	// PhaseAuthentication is a BRC-103 frame that failed to decode or verify.
	PhaseAuthentication ErrorPhase = "authentication"

	// PhaseApplication is a verified event that was rejected: an invalid
	// envelope, an identity change, or a handler panic.
	PhaseApplication ErrorPhase = "application"

	// PhaseSend is an event that could not be signed or sent.
	PhaseSend ErrorPhase = "send"
)

// ErrorContext describes where an error reported to an ErrorHandler occurred.
type ErrorContext struct {
	// Phase is the stage of the connection the error belongs to.
	Phase ErrorPhase

	// SocketID is the Socket.IO socket id, if one was assigned.
	SocketID string

	// EventName is the application event involved, if known.
	EventName string
}

// ErrorHandler receives errors that end a connection or that have no caller
// to return to, such as a malformed frame from the peer.
//
// Parameters:
// - err: the error; match it against the package's sentinel errors with errors.Is.
// - ec: where the error occurred.
type ErrorHandler func(err error, ec ErrorContext)
