package authsocket

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
)

// Structural limits from @bsv/authsocket-client's eventPayload.ts. Both sides
// apply them to every payload they receive, so a sender that exceeds them is
// dropped by the receiver; Emit refuses such a payload instead of sending it.
const (
	maxEventDepth = 64
	maxEventNodes = 100_000

	// Per-value size estimates eventPayload.ts adds up and compares with the
	// payload limit, independent of the actual JSON length.
	estimateLiteral    = 4  // null, true, false
	estimateNumber     = 24 // any number
	estimateStringWrap = 2  // a string's quotes
	estimateKeyWrap    = 3  // a key's quotes and colon
)

// Bytes is a byte slice that encodes as a JSON number array, the form
// TypeScript's Uint8Array takes in an event payload. A plain []byte encodes as
// a base64 string, which a TypeScript handler receives as a string.
type Bytes []byte

// MarshalJSON encodes b as a JSON array of numbers from 0 to 255.
//
// Returns:
// - The JSON array; a nil Bytes encodes as [], as an empty Uint8Array does.
func (b Bytes) MarshalJSON() ([]byte, error) {
	out := make([]byte, 0, 2+len(b)*4)
	out = append(out, '[')

	for i, v := range b {
		if i > 0 {
			out = append(out, ',')
		}

		out = strconv.AppendUint(out, uint64(v), 10)
	}

	return append(out, ']'), nil
}

// UnmarshalJSON decodes a JSON array of integers from 0 to 255 into b.
//
// Parameters:
// - data: the JSON array.
//
// Returns:
// - An error wrapping ErrInvalidEnvelope when data is not such an array.
func (b *Bytes) UnmarshalJSON(data []byte) error {
	var nums []int
	if err := json.Unmarshal(data, &nums); err != nil {
		return fmt.Errorf("%w: byte array: %w", ErrInvalidEnvelope, err)
	}

	out := make(Bytes, len(nums))

	for i, n := range nums {
		if n < 0 || n > math.MaxUint8 {
			return fmt.Errorf("%w: byte array value %d is out of range", ErrInvalidEnvelope, n)
		}

		out[i] = byte(n)
	}

	*b = out

	return nil
}

// envelope is one decoded application event.
type envelope struct {
	EventName string
	Data      json.RawMessage
}

// encodeEnvelope builds the payload of an application event: the UTF-8 JSON
// {"eventName": name, "data": data}, without "data" when data is nil or a
// nil json.RawMessage. HTML
// characters are not escaped, matching JSON.stringify.
//
// The encoded payload must pass the checks a receiver applies, so a payload
// the TypeScript client would reject (a -0, an unsafe key, a structure over
// its limits) is refused here rather than sent.
func encodeEnvelope(name string, data any, maxBytes int) ([]byte, error) {
	if err := checkEventName(name); err != nil {
		return nil, err
	}

	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	// A nil json.RawMessage is the data a Handler receives for an event
	// without data; passing it back on sends no data either.
	if raw, ok := data.(json.RawMessage); ok && raw == nil {
		data = nil
	}

	var err error
	if data == nil {
		err = enc.Encode(struct {
			EventName string `json:"eventName"`
		}{name})
	} else {
		err = enc.Encode(struct {
			EventName string `json:"eventName"`
			Data      any    `json:"data"`
		}{name, data})
	}

	if err != nil {
		return nil, fmt.Errorf("%w: encode %q: %w", ErrInvalidEnvelope, name, err)
	}

	// Encoder.Encode terminates the value with a newline.
	payload := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	if err = checkPayload(payload, maxBytes); err != nil {
		return nil, err
	}

	return payload, nil
}

// decodeEnvelope accepts exactly {"eventName": name, "data"?: value} in valid
// UTF-8, the shape parseAuthSocketEventPayload in @bsv/authsocket-client
// accepts.
func decodeEnvelope(payload []byte, maxBytes int) (envelope, error) {
	if err := checkPayload(payload, maxBytes); err != nil {
		return envelope{}, err
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return envelope{}, fmt.Errorf("%w: payload is not a JSON object", ErrInvalidEnvelope)
	}

	for k := range fields {
		if k != "eventName" && k != "data" {
			return envelope{}, fmt.Errorf("%w: unexpected field %q", ErrInvalidEnvelope, k)
		}
	}

	var env envelope
	if err := json.Unmarshal(fields["eventName"], &env.EventName); err != nil {
		return envelope{}, fmt.Errorf("%w: eventName must be a string", ErrInvalidEnvelope)
	}

	if err := checkEventName(env.EventName); err != nil {
		return envelope{}, err
	}

	env.Data = fields["data"]

	return env, nil
}

// checkEventName applies assertEventName from @bsv/authsocket-client:
// non-empty, at most MaxEventNameBytes of valid UTF-8, not a reserved
// Socket.IO name, and free of C0/C1 control and bidirectional formatting
// characters, which could disguise one event name as another in logs.
func checkEventName(name string) error {
	if name == "" || len(name) > MaxEventNameBytes {
		return fmt.Errorf("%w: empty or over %d bytes", ErrInvalidEventName, MaxEventNameBytes)
	}

	if isReservedEventName(name) {
		return fmt.Errorf("%w: %q is reserved", ErrInvalidEventName, name)
	}

	if !utf8.ValidString(name) {
		return fmt.Errorf("%w: not valid UTF-8", ErrInvalidEventName)
	}

	for _, r := range name {
		if isUnsafeRune(r) {
			return fmt.Errorf("%w: contains control or bidirectional formatting characters", ErrInvalidEventName)
		}
	}

	return nil
}

// isReservedEventName reports Socket.IO lifecycle names, which a signed event
// may not use: a remote "disconnect" must never reach a handler as if it were
// a real one.
func isReservedEventName(name string) bool {
	switch name {
	case "_unknown", "connect", "connect_error", "disconnect", "disconnecting", "newListener", "removeListener":
		return true
	default:
		return false
	}
}

// isUnsafeRune reports C0 and C1 control characters and the bidirectional
// embedding, override and isolate characters.
func isUnsafeRune(r rune) bool {
	return r <= 0x1f || (r >= 0x7f && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// isUnsafeKey reports object keys eventPayload.ts rejects anywhere in the
// payload, because they would reach a JavaScript object's prototype.
func isUnsafeKey(key string) bool {
	switch key {
	case "__proto__", "constructor", "prototype":
		return true
	default:
		return false
	}
}

// checkPayload applies the checks @bsv/authsocket-client makes on a received
// payload, before its envelope is read: the byte limit, valid UTF-8, one JSON
// value, and the structural limits of payloadLimits.
func checkPayload(payload []byte, maxBytes int) error {
	if len(payload) > maxBytes {
		return fmt.Errorf("%w: %d bytes, over the %d limit", ErrPayloadTooLarge, len(payload), maxBytes)
	}

	if !utf8.Valid(payload) {
		return fmt.Errorf("%w: payload is not valid UTF-8", ErrInvalidEnvelope)
	}

	return checkStructure(payload, maxBytes)
}

// checkStructure streams the JSON tokens of payload, so a deeply nested or
// very large structure is refused as soon as it crosses a limit, before it is
// held in memory.
func checkStructure(payload []byte, maxBytes int) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()

	w := payloadLimits{maxBytes: maxBytes}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidEnvelope, err)
		}

		if err = w.token(tok); err != nil {
			return err
		}
	}

	if !w.done {
		return fmt.Errorf("%w: payload is empty or truncated", ErrInvalidEnvelope)
	}

	return nil
}

// payloadLimits counts a JSON value's nodes, depth and estimated size the
// way snapshotBoundedJsonValue in eventPayload.ts does. A duplicated object
// key counts each time it appears, where JSON.parse keeps only the last, so
// this is stricter for payloads that neither side's encoder produces.
type payloadLimits struct {
	maxBytes int
	bytes    int
	nodes    int
	stack    []container
	done     bool
}

// container is one open JSON object or array.
type container struct {
	object    bool
	expectKey bool
}

// token accounts for the next token of the payload.
func (w *payloadLimits) token(tok json.Token) error {
	if w.done {
		return fmt.Errorf("%w: trailing data after the payload", ErrInvalidEnvelope)
	}

	if d, ok := tok.(json.Delim); ok && (d == '}' || d == ']') {
		w.stack = w.stack[:len(w.stack)-1]
		w.endValue()

		return nil
	}

	if key, ok := tok.(string); ok && w.expectingKey() {
		return w.key(key)
	}

	return w.value(tok)
}

// value accounts for a scalar or the start of an object or array.
func (w *payloadLimits) value(tok json.Token) error {
	w.nodes++
	if w.nodes > maxEventNodes || len(w.stack) > maxEventDepth {
		return fmt.Errorf("%w: data exceeds its structural limit", ErrInvalidEnvelope)
	}

	switch v := tok.(type) {
	case json.Delim:
		w.stack = append(w.stack, container{object: v == '{', expectKey: v == '{'})
		return nil
	case string:
		w.bytes += len(v) + estimateStringWrap
	case json.Number:
		if err := checkNumber(v); err != nil {
			return err
		}

		w.bytes += estimateNumber
	default:
		w.bytes += estimateLiteral
	}

	w.endValue()

	return w.checkBytes()
}

// key accounts for an object key.
func (w *payloadLimits) key(key string) error {
	if isUnsafeKey(key) {
		return fmt.Errorf("%w: unsafe property key %q", ErrInvalidEnvelope, key)
	}

	w.stack[len(w.stack)-1].expectKey = false
	w.bytes += len(key) + estimateKeyWrap

	return w.checkBytes()
}

// endValue records that a value has ended: the next token in an object is a
// key, and the end of the root value ends the payload.
func (w *payloadLimits) endValue() {
	if len(w.stack) == 0 {
		w.done = true
		return
	}

	if top := &w.stack[len(w.stack)-1]; top.object {
		top.expectKey = true
	}
}

// expectingKey reports whether the next string token is an object key.
func (w *payloadLimits) expectingKey() bool {
	return len(w.stack) > 0 && w.stack[len(w.stack)-1].expectKey
}

// checkBytes compares the running size estimate with the payload limit.
func (w *payloadLimits) checkBytes() error {
	if w.bytes > w.maxBytes {
		return fmt.Errorf("%w: estimated size is over the %d limit", ErrPayloadTooLarge, w.maxBytes)
	}

	return nil
}

// checkNumber rejects numbers JSON.parse turns into a value eventPayload.ts
// refuses: one too large to be finite, or negative zero.
func checkNumber(n json.Number) error {
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil || math.IsInf(f, 0) {
		return fmt.Errorf("%w: number %s is not finite", ErrInvalidEnvelope, n)
	}

	if f == 0 && math.Signbit(f) {
		return fmt.Errorf("%w: negative zero is ambiguous", ErrInvalidEnvelope)
	}

	return nil
}
