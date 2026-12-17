package authsocket

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bsv-blockchain/go-sdk/auth"
)

// These fuzz tests are in package authsocket: the envelope codec they
// target is unexported.

// FuzzDecodeEnvelope checks that the decoder never panics, and that a payload
// it accepts re-encodes to one it decodes the same way.
func FuzzDecodeEnvelope(f *testing.F) {
	for _, seed := range []string{
		`{"eventName":"ping","data":{"n":1,"bytes":[0,255]}}`,
		`{"eventName":"ready"}`,
		`{"eventName":"x","data":null}`,
		`{"eventName":"x","data":[[[[]]]]}`,
		`{"eventName":"x","data":-0}`,
		`{"eventName":"x","data":{"__proto__":1}}`,
		`{"eventName":"disconnect"}`,
		"{\"eventName\":\"a\u202e\"}",
		"{\"eventName\":\"x\",\"data\":\"\xff\"}",
		`[]`,
		``,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, payload []byte) {
		env, err := decodeEnvelope(payload, DefaultMaxEventPayloadBytes)
		if err != nil {
			requireEnvelopeError(t, err)
			return
		}

		requireReencodes(t, payload, env)
	})
}

// requireEnvelopeError fails t unless err wraps an envelope sentinel.
func requireEnvelopeError(t *testing.T, err error) {
	t.Helper()

	if !errors.Is(err, ErrInvalidEnvelope) && !errors.Is(err, ErrInvalidEventName) && !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("decode error outside the envelope sentinels: %v", err)
	}
}

// requireReencodes fails t unless env, decoded from payload, re-encodes to a
// payload that decodes the same way. Compacting escapes U+2028 and U+2029,
// which can grow a payload past the limit; anything else must re-encode.
func requireReencodes(t *testing.T, payload []byte, env envelope) {
	t.Helper()

	again, err := encodeEnvelope(env.EventName, env.Data, DefaultMaxEventPayloadBytes)
	if errors.Is(err, ErrPayloadTooLarge) {
		return
	}

	if err != nil {
		t.Fatalf("accepted %q but cannot re-encode it: %v", payload, err)
	}

	back, err := decodeEnvelope(again, DefaultMaxEventPayloadBytes)
	if err != nil {
		t.Fatalf("re-encoded %q does not decode: %v", again, err)
	}

	if back.EventName != env.EventName || !bytes.Equal(compact(t, back.Data), compact(t, env.Data)) {
		t.Fatalf("round trip changed %q into %q", payload, again)
	}
}

// compact returns data without insignificant whitespace.
func compact(t *testing.T, data json.RawMessage) []byte {
	t.Helper()

	if data == nil {
		return nil
	}

	var buf bytes.Buffer
	if err := json.Compact(&buf, data); err != nil {
		t.Fatalf("compact %q: %v", data, err)
	}

	return buf.Bytes()
}

// FuzzCheckEventName checks the event-name rules against their definition.
func FuzzCheckEventName(f *testing.F) {
	for _, seed := range []string{"ping", "", "connect", "a\u0007", "a\u202eb", "é", strings.Repeat("a", 257), "\xff"} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, name string) {
		err := checkEventName(name)
		if valid := isValidEventName(name); valid != (err == nil) {
			t.Fatalf("checkEventName(%q) = %v, want valid=%v", name, err, valid)
		}

		if err == nil {
			requireNameRoundTrips(t, name)
		}
	})
}

// isValidEventName restates the event-name rules independently of checkEventName.
func isValidEventName(name string) bool {
	return name != "" && len(name) <= MaxEventNameBytes && utf8.ValidString(name) &&
		!isReservedEventName(name) && strings.IndexFunc(name, isUnsafeRune) < 0
}

// requireNameRoundTrips fails t unless a valid name survives an envelope.
func requireNameRoundTrips(t *testing.T, name string) {
	t.Helper()

	payload, err := encodeEnvelope(name, nil, DefaultMaxEventPayloadBytes)
	if err != nil {
		t.Fatalf("valid name %q does not encode: %v", name, err)
	}

	env, err := decodeEnvelope(payload, DefaultMaxEventPayloadBytes)
	if err != nil || env.EventName != name {
		t.Fatalf("name %q came back as %q, %v", name, env.EventName, err)
	}
}

// FuzzTransportReceive checks that any JSON frame either reaches the Peer
// handler as an AuthMessage or fails the Transport, without panicking.
func FuzzTransportReceive(f *testing.F) {
	for _, seed := range []string{
		`{"version":"0.1","messageType":"general","identityKey":"034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa","payload":[1,2]}`, // gitleaks:allow (public identity key)
		`{"identityKey":"not-a-key"}`,
		`{"payload":"AAE="}`,
		`{}`,
		`[]`,
		`"x"`,
		`null`,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, frame []byte) {
		var arg any
		if json.Unmarshal(frame, &arg) != nil {
			return
		}

		var (
			delivered int
			failures  int
		)

		tr := NewTransport(func(string, ...any) error { return nil }, func(error) { failures++ })
		if err := tr.OnData(func(_ context.Context, m *auth.AuthMessage) error {
			if m == nil {
				t.Fatal("nil AuthMessage delivered")
			}

			delivered++

			return nil
		}); err != nil {
			t.Fatal(err)
		}

		tr.Receive(arg)

		if delivered+failures != 1 {
			t.Fatalf("frame %q: delivered %d, failed %d", frame, delivered, failures)
		}
	})
}
