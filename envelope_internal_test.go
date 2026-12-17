package authsocket

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tsEnvelope is the payload encodeAuthSocketEventPayload in
// @bsv/authsocket-client 2.1.11 produced for
// ("sendMessage", {body: "héllo <&> 🙂", n: 1, bytes: Uint8Array [0, 255]}),
// captured once alongside the frames in transport_test.go.
const tsEnvelope = `{"eventName":"sendMessage","data":{"body":"héllo <&> 🙂","n":1,"bytes":[0,255]}}`

func TestEncodeEnvelopeMatchesTypeScript(t *testing.T) {
	t.Parallel()

	data := struct {
		Body  string `json:"body"`
		N     int    `json:"n"`
		Bytes Bytes  `json:"bytes"`
	}{"héllo <&> 🙂", 1, Bytes{0, 255}}

	got, err := encodeEnvelope("sendMessage", data, DefaultMaxEventPayloadBytes)
	require.NoError(t, err)
	// Byte for byte, not JSONEq: key order and escaping must match too.
	requireSameBytes(t, []byte(tsEnvelope), got)

	env, err := decodeEnvelope([]byte(tsEnvelope), DefaultMaxEventPayloadBytes)
	require.NoError(t, err)
	assert.Equal(t, "sendMessage", env.EventName)
	assert.JSONEq(t, `{"body":"héllo <&> 🙂","n":1,"bytes":[0,255]}`, string(env.Data))
}

// requireSameBytes fails t unless got is exactly want. Signatures cover the
// exact bytes, so an equivalent JSON encoding is not enough.
func requireSameBytes(t *testing.T, want, got []byte) {
	t.Helper()

	if !bytes.Equal(want, got) {
		t.Fatalf("bytes differ\n got: %s\nwant: %s", got, want)
	}
}

func TestEncodeEnvelopeWithoutData(t *testing.T) {
	t.Parallel()

	for name, data := range map[string]any{"nil": nil, "nil RawMessage": json.RawMessage(nil)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := encodeEnvelope("ready", data, DefaultMaxEventPayloadBytes)
			require.NoError(t, err)
			assert.JSONEq(t, `{"eventName":"ready"}`, string(got))
		})
	}

	got, err := encodeEnvelope("ready", json.RawMessage("null"), DefaultMaxEventPayloadBytes)
	require.NoError(t, err)
	assert.JSONEq(t, `{"eventName":"ready","data":null}`, string(got), "an explicit null is kept")
}

func TestEncodeEnvelopeRejects(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		event   string
		data    any
		wantErr error
	}{
		{"reserved name", "connect", nil, ErrInvalidEventName},
		{"invalid UTF-8 name", "a\xffb", nil, ErrInvalidEventName},
		{"unencodable data", "x", func() {}, ErrInvalidEnvelope},
		{"NaN", "x", math.NaN(), ErrInvalidEnvelope},
		{"negative zero", "x", math.Copysign(0, -1), ErrInvalidEnvelope},
		{"unsafe key", "x", map[string]int{"__proto__": 1}, ErrInvalidEnvelope},
		{"over the byte limit", "x", strings.Repeat("a", 120), ErrPayloadTooLarge},
		{"over the size estimate", "x", make([]int, 10), ErrPayloadTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := encodeEnvelope(tc.event, tc.data, 128)
			require.ErrorIs(t, err, tc.wantErr)
		})
	}
}

// TestDecodeEnvelope mirrors the rules of parseAuthSocketEventPayload and
// assertEventName in @bsv/authsocket-client.
func TestDecodeEnvelope(t *testing.T) {
	t.Parallel()

	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }

	for _, tc := range []struct {
		name     string
		payload  string
		maxBytes int
		wantErr  error
	}{
		{"event with data", `{"eventName":"joinRoom","data":"r"}`, 0, nil},
		{"event without data", `{"eventName":"authenticated"}`, 0, nil},
		{"explicit null data", `{"eventName":"x","data":null}`, 0, nil},
		{"surrounding whitespace", " \n{\"eventName\":\"x\"}\t", 0, nil},
		{"256-byte name", `{"eventName":"` + strings.Repeat("a", 256) + `"}`, 0, nil},
		{"257-byte name", `{"eventName":"` + strings.Repeat("a", 257) + `"}`, 0, ErrInvalidEventName},
		{"multibyte name over 256 bytes", `{"eventName":"` + strings.Repeat("é", 129) + `"}`, 0, ErrInvalidEventName},
		{"reserved disconnect", `{"eventName":"disconnect"}`, 0, ErrInvalidEventName},
		{"reserved newListener", `{"eventName":"newListener"}`, 0, ErrInvalidEventName},
		{"reserved _unknown", `{"eventName":"_unknown"}`, 0, ErrInvalidEventName},
		{"empty name", `{"eventName":""}`, 0, ErrInvalidEventName},
		{"null name", `{"eventName":null}`, 0, ErrInvalidEventName},
		{"numeric name", `{"eventName":1}`, 0, ErrInvalidEnvelope},
		{"missing name", `{"data":1}`, 0, ErrInvalidEnvelope},
		{"C0 control", `{"eventName":"a\u0007"}`, 0, ErrInvalidEventName},
		{"DEL", `{"eventName":"a\u007f"}`, 0, ErrInvalidEventName},
		{"C1 control", `{"eventName":"a\u0085"}`, 0, ErrInvalidEventName},
		{"bidi override", "{\"eventName\":\"a\u202e\"}", 0, ErrInvalidEventName},
		{"bidi isolate", "{\"eventName\":\"a\u2066\"}", 0, ErrInvalidEventName},
		{"extra field", `{"eventName":"x","extra":1}`, 0, ErrInvalidEnvelope},
		{"array", `["x"]`, 0, ErrInvalidEnvelope},
		{"string", `"x"`, 0, ErrInvalidEnvelope},
		{"null", `null`, 0, ErrInvalidEnvelope},
		{"empty", ``, 0, ErrInvalidEnvelope},
		{"truncated", `{"eventName":"x"`, 0, ErrInvalidEnvelope},
		{"trailing value", `{"eventName":"x"} {}`, 0, ErrInvalidEnvelope},
		{"syntax error", `{"eventName" "x"}`, 0, ErrInvalidEnvelope},
		{"invalid UTF-8", "{\"eventName\":\"x\",\"data\":\"\xff\"}", 0, ErrInvalidEnvelope},
		{"over 1 MiB", `{"eventName":"x","data":"` + strings.Repeat("a", 1<<20) + `"}`, 0, ErrPayloadTooLarge},
		{"unsafe key __proto__", `{"eventName":"x","data":{"__proto__":1}}`, 0, ErrInvalidEnvelope},
		{"unsafe key constructor", `{"eventName":"x","data":[{"constructor":1}]}`, 0, ErrInvalidEnvelope},
		{"unsafe key prototype", `{"eventName":"x","data":{"a":{"prototype":1}}}`, 0, ErrInvalidEnvelope},
		{"unsafe envelope key", `{"__proto__":1,"eventName":"x"}`, 0, ErrInvalidEnvelope},
		// The envelope object is at depth 0, so data's innermost array is at
		// the depth of its nesting.
		{"depth 64", `{"eventName":"x","data":` + deep(64) + `}`, 0, nil},
		{"depth 65", `{"eventName":"x","data":` + deep(65) + `}`, 0, ErrInvalidEnvelope},
		// The envelope object, the name and the data array are nodes too.
		{"100000 nodes", `{"eventName":"x","data":[` + strings.Repeat("null,", 99_996) + `null]}`, 0, nil},
		{"100001 nodes", `{"eventName":"x","data":[` + strings.Repeat("null,", 99_997) + `null]}`, 0, ErrInvalidEnvelope},
		{"negative zero", `{"eventName":"x","data":-0}`, 0, ErrInvalidEnvelope},
		{"negative zero exponent", `{"eventName":"x","data":-0.0e5}`, 0, ErrInvalidEnvelope},
		{"underflow to negative zero", `{"eventName":"x","data":-1e-400}`, 0, ErrInvalidEnvelope},
		{"positive zero", `{"eventName":"x","data":0}`, 0, nil},
		{"infinite number", `{"eventName":"x","data":1e400}`, 0, ErrInvalidEnvelope},
		{"numbers count 24 bytes each", `{"eventName":"x","data":[1,2,3,4]}`, 100, ErrPayloadTooLarge},
		{"literals count 4 bytes each", `{"eventName":"x","data":[true,false,null]}`, 100, nil},
		{"keys count toward the estimate", `{"eventName":"x","data":{"` + strings.Repeat("k", 80) + `":1}}`, 120, ErrPayloadTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			maxBytes := cmpOrDefault(tc.maxBytes)

			env, err := decodeEnvelope([]byte(tc.payload), maxBytes)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}

			require.NoError(t, err)
			assert.NotEmpty(t, env.EventName)
		})
	}
}

// cmpOrDefault returns maxBytes, or the default limit for zero.
func cmpOrDefault(maxBytes int) int {
	if maxBytes == 0 {
		return DefaultMaxEventPayloadBytes
	}

	return maxBytes
}

func TestBytesJSON(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		in   Bytes
		want string
	}{
		{"nil", nil, `[]`},
		{"empty", Bytes{}, `[]`},
		{"values", Bytes{0, 1, 127, 128, 255}, `[0,1,127,128,255]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := json.Marshal(tc.in)
			require.NoError(t, err)
			assert.JSONEq(t, tc.want, string(got))

			var back Bytes
			require.NoError(t, json.Unmarshal(got, &back))
			assert.True(t, bytes.Equal(tc.in, back))
		})
	}

	for _, bad := range []string{`[256]`, `[-1]`, `"AAE="`, `[1.5]`, `{}`} {
		var b Bytes
		require.ErrorIs(t, json.Unmarshal([]byte(bad), &b), ErrInvalidEnvelope, bad)
	}
}
