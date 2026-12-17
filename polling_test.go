package authsocket_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/auth"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bsv-blockchain/go-authsocket"
)

// pollingClient speaks raw Engine.IO v4 / Socket.IO v5 over HTTP
// long-polling, the transport socket.io-client starts on before it upgrades:
//
//	0{...}                  engine OPEN (server -> client, carries sid)
//	40                      socket CONNECT to the main namespace
//	42["authMessage",{...}] engine MESSAGE + socket EVENT
//	2 / 3                   engine PING / PONG
//
// Packets in one HTTP body are separated by \x1e.
type pollingClient struct {
	url string // the polling URL with the session id
	hc  *http.Client
	ctx context.Context //nolint:containedctx // bounds the test's long-polls
}

// newPollingClient opens a polling session and connects to the main namespace.
func newPollingClient(t *testing.T, serverURL string) *pollingClient {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	p := &pollingClient{url: serverURL + authsocket.DefaultPath + "?EIO=4&transport=polling", hc: &http.Client{}, ctx: ctx}

	packets, err := p.get()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(packets[0], "0{"), "open packet %q", packets[0])

	var open struct {
		Sid string `json:"sid"`
	}
	require.NoError(t, json.Unmarshal([]byte(packets[0][1:]), &open))
	p.url += "&sid=" + open.Sid

	require.NoError(t, p.post("40"))
	packets, err = p.get()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(packets[0], "40{"), "connect packet %q", packets[0])

	return p
}

// emit sends one Socket.IO event.
func (p *pollingClient) emit(event string, args ...any) error {
	b, err := json.Marshal(append([]any{event}, args...))
	if err != nil {
		return err
	}

	return p.post("42" + string(b))
}

// listen long-polls until the test ends, handing each event's arguments to on.
func (p *pollingClient) listen(on func(event string, args []any)) {
	for {
		packets, err := p.get()
		if err != nil {
			return
		}

		for _, pkt := range packets {
			p.handle(pkt, on)
		}
	}
}

// handle answers a ping, or decodes an event.
func (p *pollingClient) handle(pkt string, on func(event string, args []any)) {
	if pkt == "2" {
		_ = p.post("3")
		return
	}

	var data []any
	if !strings.HasPrefix(pkt, "42") || json.Unmarshal([]byte(pkt[2:]), &data) != nil || len(data) == 0 {
		return
	}

	if event, ok := data[0].(string); ok {
		on(event, data[1:])
	}
}

func (p *pollingClient) get() ([]string, error) {
	req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, p.url, http.NoBody)
	if err != nil {
		return nil, err
	}

	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, err
	}

	defer func() { _ = resp.Body.Close() }()

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status + ": " + string(b)) //nolint:err113 // test-only diagnostic
	}

	return strings.Split(string(b), "\x1e"), nil
}

func (p *pollingClient) post(body string) error {
	req, err := http.NewRequestWithContext(p.ctx, http.MethodPost, p.url, strings.NewReader(body))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "text/plain;charset=UTF-8")

	resp, err := p.hc.Do(req)
	if err != nil {
		return err
	}

	_, _ = io.Copy(io.Discard, resp.Body)

	return resp.Body.Close()
}

// TestServerOverPolling runs the BRC-103 handshake and a signed ping/pong
// over the polling transport, which browsers start on.
func TestServerOverPolling(t *testing.T) {
	t.Parallel()

	srv := newTestServer(t, authsocket.ServerOptions{}, echo)
	p := newPollingClient(t, srv.url)

	tr := authsocket.NewTransport(p.emit, func(err error) { t.Errorf("client transport: %v", err) })

	go p.listen(func(event string, args []any) {
		if event == authsocket.AuthMessageEvent {
			tr.Receive(args...)
		}
	})

	w, _ := newWallet(t)
	peer := auth.NewPeer(&auth.PeerOptions{Wallet: w, Transport: tr, Logger: discard()})

	pongs := make(chan []byte, 1)

	peer.ListenForGeneralMessages(func(_ context.Context, sender *ec.PublicKey, payload []byte) error {
		assert.True(t, sender.IsEqual(srv.key))

		pongs <- payload

		return nil
	})

	require.NoError(t, peer.ToPeer(testCtx(t), []byte(`{"eventName":"ping","data":"polled"}`), nil, int(waitFor.Milliseconds())))
	assert.JSONEq(t, `{"eventName":"pong","data":"polled"}`, string(receive(t, pongs)))
}
