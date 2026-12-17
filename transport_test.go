package authsocket_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/bsv-blockchain/go-sdk/auth"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-authsocket"
)

// A BRC-103 handshake and one general message between two @bsv/sdk 4.2.2
// Peers, each frame as JSON.stringify leaves the AuthMessage that
// @bsv/authsocket-client 2.1.11 hands to socket.emit. The general message's
// payload was encoded by that package's encodeAuthSocketEventPayload.
//
// The frames were captured once, by a throwaway script run against those
// packages; nothing Node-related is part of this repository. The identity
// keys are fixed so the tests can sign and verify as either side; nonces and
// signatures came from that run. gitleaks reads the public identity keys in
// the frames as secrets, hence the allow markers.
const (
	tsClientPrivateKey = "1111111111111111111111111111111111111111111111111111111111111111"
	tsServerPrivateKey = "2222222222222222222222222222222222222222222222222222222222222222"
	tsPayload          = `{"eventName":"sendMessage","data":{"body":"héllo <&> 🙂","n":1,"bytes":[0,255]}}`

	tsInitialRequest = `{"version":"0.1","messageType":"initialRequest","identityKey":"034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa","initialNonce":"K93ENaXfzHQjniL/u5GiXS6dVO/zycZDANS8k1y8AOjjgeqslytTw/jik/uI1DjP","requestedCertificates":{"certifiers":[],"types":{}}}` // gitleaks:allow (public identity keys)

	tsInitialResponse = `{"version":"0.1","messageType":"initialResponse","identityKey":"02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27","initialNonce":"m+srDuAD4i1d4GnyhLcMjBA7h0CPiqo2MQG238K90Exbm7QBniG7QZyVcx67qEja","yourNonce":"K93ENaXfzHQjniL/u5GiXS6dVO/zycZDANS8k1y8AOjjgeqslytTw/jik/uI1DjP","requestedCertificates":{"certifiers":[],"types":{}},"signature":[48,69,2,33,0,177,195,161,235,33,215,22,200,172,148,204,13,190,27,148,159,23,124,204,214,177,188,175,235,57,57,98,248,78,133,100,153,2,32,54,217,254,78,43,190,85,151,149,230,34,157,161,123,233,176,186,223,169,198,145,246,155,227,171,46,250,193,123,61,38,77]}` // gitleaks:allow (public identity keys)

	tsGeneral = `{"version":"0.1","messageType":"general","identityKey":"034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa","nonce":"tfXIE5dNKe2zvh4BawiiUns2EZLLAMvTJrlhwRY6Tyo=","yourNonce":"m+srDuAD4i1d4GnyhLcMjBA7h0CPiqo2MQG238K90Exbm7QBniG7QZyVcx67qEja","payload":[123,34,101,118,101,110,116,78,97,109,101,34,58,34,115,101,110,100,77,101,115,115,97,103,101,34,44,34,100,97,116,97,34,58,123,34,98,111,100,121,34,58,34,104,195,169,108,108,111,32,60,38,62,32,240,159,153,130,34,44,34,110,34,58,49,44,34,98,121,116,101,115,34,58,91,48,44,50,53,53,93,125,125],"signature":[48,69,2,33,0,224,166,19,142,116,152,8,241,175,99,207,9,214,170,83,151,167,13,209,88,142,204,231,249,158,139,65,250,191,241,162,117,2,32,87,53,125,77,148,241,216,178,136,230,151,84,140,1,57,184,119,162,5,219,3,162,105,191,193,82,103,128,240,10,89,191]}` // gitleaks:allow (public identity keys)
)

// fixtureWallet signs and verifies with the Go wallet for k, but accepts
// every nonce HMAC. The fixture's nonces were made by the TS SDK, which
// derives the nonce HMAC key differently from go-sdk (security level 2 and a
// UTF-8-decoded key ID, against level 1 and the raw bytes), so neither SDK
// verifies the other's nonces. BRC-103 only ever has a peer verify its own
// nonces, so live sessions are unaffected; the signature checks below, which
// interop depends on, still run.
type fixtureWallet struct {
	wallet.Interface
}

// VerifyHMAC accepts every HMAC.
func (fixtureWallet) VerifyHMAC(context.Context, wallet.VerifyHMACArgs, string) (*wallet.VerifyHMACResult, error) {
	return &wallet.VerifyHMACResult{Valid: true}, nil
}

// tsFrame decodes a captured frame into the form the Socket.IO parser hands
// to an event listener.
func tsFrame(t testing.TB, frame string) map[string]any {
	t.Helper()

	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(frame), &m))

	return m
}

// tsKey returns a fixture identity key.
func tsKey(t testing.TB, hex string) *ec.PrivateKey {
	t.Helper()

	k, err := ec.PrivateKeyFromHex(hex)
	require.NoError(t, err)

	return k
}

// requireSignedBytes fails t unless got is exactly want. Signatures cover
// the exact bytes, so an equivalent JSON encoding is not enough.
func requireSignedBytes(t testing.TB, want, got []byte) {
	t.Helper()

	if !bytes.Equal(want, got) {
		t.Fatalf("signed bytes differ\n got: %s\nwant: %s", got, want)
	}
}

// captureTransport returns a Transport whose sends land on the returned
// channel and whose failures fail the test.
func captureTransport(t testing.TB) (*authsocket.Transport, <-chan map[string]any) {
	t.Helper()

	sent := make(chan map[string]any, 4)
	tr := authsocket.NewTransport(func(event string, args ...any) error {
		assert.Equal(t, authsocket.AuthMessageEvent, event)
		require.Len(t, args, 1)

		sent <- args[0].(map[string]any)

		return nil
	}, func(err error) { t.Errorf("transport failed: %v", err) })

	return tr, sent
}

// TestTransportRoundTripsTypeScriptFrames pins the wire shape against the
// TypeScript SDK rather than against the Go Transport itself: every TS frame
// decodes, and Send writes it back out field for field as TS sent it.
func TestTransportRoundTripsTypeScriptFrames(t *testing.T) {
	t.Parallel()

	clientKey := tsKey(t, tsClientPrivateKey).PubKey()
	serverKey := tsKey(t, tsServerPrivateKey).PubKey()

	for _, tc := range []struct {
		name   string
		frame  string
		sender *ec.PublicKey
	}{
		{"initialRequest", tsInitialRequest, clientKey},
		{"initialResponse", tsInitialResponse, serverKey},
		{"general", tsGeneral, clientKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tr, sent := captureTransport(t)

			var got *auth.AuthMessage

			require.NoError(t, tr.OnData(func(_ context.Context, m *auth.AuthMessage) error {
				got = m
				return nil
			}))

			frame := tsFrame(t, tc.frame)
			tr.Receive(frame)
			require.NotNil(t, got)
			assert.Equal(t, auth.MessageType(tc.name), got.MessageType)
			assert.True(t, got.IdentityKey.IsEqual(tc.sender))

			if got.MessageType == auth.MessageTypeGeneral {
				requireSignedBytes(t, []byte(tsPayload), got.Payload)
			}

			require.NoError(t, tr.Send(context.Background(), got))
			assert.Equal(t, frame, receive(t, sent))
		})
	}
}

// TestPeerAnswersTypeScriptInitialRequest feeds the TS initialRequest to a
// Go Peer, which answers with an initialResponse to that nonce.
func TestPeerAnswersTypeScriptInitialRequest(t *testing.T) {
	t.Parallel()

	tr, sent := captureTransport(t)
	auth.NewPeer(&auth.PeerOptions{Wallet: walletFor(t, tsKey(t, tsServerPrivateKey)), Transport: tr, Logger: discard()})

	request := tsFrame(t, tsInitialRequest)
	tr.Receive(request)

	reply := receive(t, sent)
	assert.Equal(t, string(auth.MessageTypeInitialResponse), reply["messageType"])
	assert.Equal(t, request["initialNonce"], reply["yourNonce"])
	assert.Equal(t, tsKey(t, tsServerPrivateKey).PubKey().ToDERHex(), reply["identityKey"])
}

// TestPeerVerifiesTypeScriptInitialResponse runs the client side of the TS
// handshake in a Go Peer: the TS server's nonce and signature verify, and
// the session authenticates.
func TestPeerVerifiesTypeScriptInitialResponse(t *testing.T) {
	t.Parallel()

	request, response := tsFrame(t, tsInitialRequest), tsFrame(t, tsInitialResponse)

	sessions := auth.NewSessionManager()
	require.NoError(t, sessions.AddSession(&auth.PeerSession{SessionNonce: request["initialNonce"].(string)}))

	tr, _ := captureTransport(t)
	auth.NewPeer(&auth.PeerOptions{
		Wallet:         fixtureWallet{walletFor(t, tsKey(t, tsClientPrivateKey))},
		Transport:      tr,
		SessionManager: sessions,
		Logger:         discard(),
	})

	tr.Receive(response)

	session, err := sessions.GetSession(request["initialNonce"].(string))
	require.NoError(t, err)
	assert.True(t, session.IsAuthenticated)
	assert.True(t, session.PeerIdentityKey.IsEqual(tsKey(t, tsServerPrivateKey).PubKey()))
	assert.Equal(t, response["initialNonce"], session.PeerNonce)
}

// TestPeerVerifiesTypeScriptGeneralMessage hands the TS general message to
// a Go Peer holding the session the TS handshake set up: the signature
// verifies and the payload arrives unchanged.
func TestPeerVerifiesTypeScriptGeneralMessage(t *testing.T) {
	t.Parallel()

	request, response := tsFrame(t, tsInitialRequest), tsFrame(t, tsInitialResponse)
	clientKey := tsKey(t, tsClientPrivateKey).PubKey()

	sessions := auth.NewSessionManager()
	require.NoError(t, sessions.AddSession(&auth.PeerSession{
		IsAuthenticated: true,
		SessionNonce:    response["initialNonce"].(string),
		PeerNonce:       request["initialNonce"].(string),
		PeerIdentityKey: clientKey,
	}))

	tr, _ := captureTransport(t)
	peer := auth.NewPeer(&auth.PeerOptions{
		Wallet:         fixtureWallet{walletFor(t, tsKey(t, tsServerPrivateKey))},
		Transport:      tr,
		SessionManager: sessions,
		Logger:         discard(),
	})

	type general struct {
		sender  *ec.PublicKey
		payload []byte
	}

	got := make(chan general, 1)

	peer.ListenForGeneralMessages(func(_ context.Context, sender *ec.PublicKey, payload []byte) error {
		got <- general{sender, payload}
		return nil
	})

	tr.Receive(tsFrame(t, tsGeneral))

	msg := receive(t, got)
	assert.True(t, msg.sender.IsEqual(clientKey))
	requireSignedBytes(t, []byte(tsPayload), msg.payload)
}

func TestTransportHandshakeCap(t *testing.T) {
	t.Parallel()

	var failure error

	tr := authsocket.NewTransport(func(string, ...any) error { return nil }, func(err error) { failure = err })
	auth.NewPeer(&auth.PeerOptions{Wallet: walletFor(t, tsKey(t, tsServerPrivateKey)), Transport: tr, Logger: discard()})

	r := &rawClient{}
	_, r.key = newWallet(t)

	for i := range 8 {
		tr.Receive(authMessageObject(t, initialRequest(t, r)))
		require.NoError(t, failure, "handshake %d refused", i+1)
	}

	tr.Receive(authMessageObject(t, initialRequest(t, r)))
	require.ErrorIs(t, failure, authsocket.ErrTooManyHandshakes)
}

func TestTransportStopsAfterFirstFailure(t *testing.T) {
	t.Parallel()

	var failures []error

	tr := authsocket.NewTransport(func(string, ...any) error { return nil }, func(err error) { failures = append(failures, err) })

	delivered := 0

	require.NoError(t, tr.OnData(func(context.Context, *auth.AuthMessage) error {
		delivered++
		return nil
	}))

	tr.Receive("not an object")
	tr.Receive(tsFrame(t, tsGeneral))

	require.Len(t, failures, 1)
	require.ErrorIs(t, failures[0], authsocket.ErrInvalidAuthMessage)
	assert.Zero(t, delivered, "frames after the failure are ignored")
}

// Errors the test doubles return.
var (
	errPeerRefused = errors.New("peer refused")
	errEmit        = errors.New("socket closed")
)

func TestTransportReportsPeerErrors(t *testing.T) {
	t.Parallel()

	var failure error

	tr := authsocket.NewTransport(func(string, ...any) error { return nil }, func(err error) { failure = err })
	require.NoError(t, tr.OnData(func(context.Context, *auth.AuthMessage) error { return errPeerRefused }))

	tr.Receive(tsFrame(t, tsGeneral))
	require.ErrorIs(t, failure, errPeerRefused)
}

func TestTransportWithoutHandler(t *testing.T) {
	t.Parallel()

	var failure error

	tr := authsocket.NewTransport(func(string, ...any) error { return nil }, func(err error) { failure = err })

	_, err := tr.GetRegisteredOnData()
	require.ErrorIs(t, err, authsocket.ErrNilHandler)
	require.ErrorIs(t, tr.OnData(nil), authsocket.ErrNilHandler)

	tr.Receive(tsFrame(t, tsGeneral))
	require.ErrorIs(t, failure, authsocket.ErrNilHandler)

	// Without onError, a failure is only swallowed.
	authsocket.NewTransport(func(string, ...any) error { return nil }, nil).Receive()
}

func TestTransportSendErrors(t *testing.T) {
	t.Parallel()

	tr := authsocket.NewTransport(func(string, ...any) error { return errEmit }, nil)

	var m auth.AuthMessage
	require.NoError(t, json.Unmarshal([]byte(tsGeneral), &m))
	require.ErrorIs(t, tr.Send(context.Background(), &m), errEmit)
}

// authMessageObject converts m to the object form the Socket.IO parser
// hands to a listener.
func authMessageObject(t testing.TB, m *auth.AuthMessage) map[string]any {
	t.Helper()

	b, err := json.Marshal(m)
	require.NoError(t, err)

	var obj map[string]any
	require.NoError(t, json.Unmarshal(b, &obj))

	return obj
}

// TestPeerRejectsTamperedTypeScriptGeneralMessage changes one payload byte
// of the TS general message: the signature check that passed above fails.
func TestPeerRejectsTamperedTypeScriptGeneralMessage(t *testing.T) {
	t.Parallel()

	request, response := tsFrame(t, tsInitialRequest), tsFrame(t, tsInitialResponse)

	sessions := auth.NewSessionManager()
	require.NoError(t, sessions.AddSession(&auth.PeerSession{
		IsAuthenticated: true,
		SessionNonce:    response["initialNonce"].(string),
		PeerNonce:       request["initialNonce"].(string),
		PeerIdentityKey: tsKey(t, tsClientPrivateKey).PubKey(),
	}))

	failures := make(chan error, 1)
	tr := authsocket.NewTransport(func(string, ...any) error { return nil }, func(err error) { failures <- err })
	auth.NewPeer(&auth.PeerOptions{
		Wallet:         fixtureWallet{walletFor(t, tsKey(t, tsServerPrivateKey))},
		Transport:      tr,
		SessionManager: sessions,
		Logger:         discard(),
	})

	frame := tsFrame(t, tsGeneral)
	payload := frame["payload"].([]any)
	payload[len(payload)-2] = float64('X')

	tr.Receive(frame)

	require.ErrorIs(t, receive(t, failures), auth.ErrInvalidSignature)
}
