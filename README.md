<div align="center">

# 🔐&nbsp;&nbsp;go-authsocket

**Mutually authenticated Socket.IO for Go, wire-compatible with @bsv/authsocket.**

<br/>

<a href="https://github.com/bsv-blockchain/go-authsocket/releases"><img src="https://img.shields.io/github/release-pre/bsv-blockchain/go-authsocket?include_prereleases&style=flat-square&logo=github&color=black" alt="Release"></a>
<a href="https://golang.org/"><img src="https://img.shields.io/github/go-mod/go-version/bsv-blockchain/go-authsocket?style=flat-square&logo=go&color=00ADD8" alt="Go Version"></a>
<a href="https://github.com/bsv-blockchain/go-authsocket/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License"></a>

<br/>

<table align="center" border="0">
  <tr>
    <td align="right">
       <code>CI / CD</code> &nbsp;&nbsp;
    </td>
    <td align="left">
       <a href="https://github.com/bsv-blockchain/go-authsocket/actions"><img src="https://img.shields.io/github/actions/workflow/status/bsv-blockchain/go-authsocket/fortress.yml?branch=main&label=build&logo=github&style=flat-square" alt="Build"></a>
       <a href="https://github.com/bsv-blockchain/go-authsocket/actions"><img src="https://img.shields.io/github/last-commit/bsv-blockchain/go-authsocket?style=flat-square&logo=git&logoColor=white&label=last%20update" alt="Last Commit"></a>
    </td>
    <td align="right">
       &nbsp;&nbsp;&nbsp;&nbsp; <code>Quality</code> &nbsp;&nbsp;
    </td>
    <td align="left">
       <a href="https://codecov.io/gh/bsv-blockchain/go-authsocket"><img src="https://codecov.io/gh/bsv-blockchain/go-authsocket/branch/main/graph/badge.svg?style=flat-square" alt="Coverage"></a>
    </td>
  </tr>

  <tr>
    <td align="right">
       <code>Security</code> &nbsp;&nbsp;
    </td>
    <td align="left">
       <a href="https://scorecard.dev/viewer/?uri=github.com/bsv-blockchain/go-authsocket"><img src="https://api.scorecard.dev/projects/github.com/bsv-blockchain/go-authsocket/badge?style=flat-square" alt="Scorecard"></a>
       <a href=".github/SECURITY.md"><img src="https://img.shields.io/badge/policy-active-success?style=flat-square&logo=security&logoColor=white" alt="Security"></a>
    </td>
    <td align="right">
       &nbsp;&nbsp;&nbsp;&nbsp; <code>Community</code> &nbsp;&nbsp;
    </td>
    <td align="left">
       <a href="https://github.com/bsv-blockchain/go-authsocket/graphs/contributors"><img src="https://img.shields.io/github/contributors/bsv-blockchain/go-authsocket?style=flat-square&color=orange" alt="Contributors"></a>
       <a href="https://deepwiki.com/bsv-blockchain/go-authsocket"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
    </td>
  </tr>
</table>

</div>

<br/>
<br/>

<div align="center">

### <code>Project Navigation</code>

</div>

<table align="center">
  <tr>
    <td align="center" width="33%">
       📦&nbsp;<a href="#-installation"><code>Installation</code></a>
    </td>
    <td align="center" width="33%">
       🧪&nbsp;<a href="#-examples--tests"><code>Examples&nbsp;&&nbsp;Tests</code></a>
    </td>
    <td align="center" width="33%">
       📚&nbsp;<a href="#-documentation"><code>Documentation</code></a>
    </td>
  </tr>
  <tr>
    <td align="center">
       🤝&nbsp;<a href="#-contributing"><code>Contributing</code></a>
    </td>
    <td align="center">
       🛠️&nbsp;<a href="#-code-standards"><code>Code&nbsp;Standards</code></a>
    </td>
    <td align="center">
       ⚡&nbsp;<a href="#-benchmarks"><code>Benchmarks</code></a>
    </td>
  </tr>
  <tr>
    <td align="center">
       🤖&nbsp;<a href="#-ai-usage--assistant-guidelines"><code>AI&nbsp;Usage</code></a>
    </td>
    <td align="center">
       ⚖️&nbsp;<a href="#-license"><code>License</code></a>
    </td>
    <td align="center">
       👥&nbsp;<a href="#-maintainers"><code>Maintainers</code></a>
    </td>
  </tr>
</table>
<br/>

## 📖 Overview

**go-authsocket** is a Go port of [@bsv/authsocket](https://github.com/bsv-blockchain/authsocket) and [@bsv/authsocket-client](https://github.com/bsv-blockchain/authsocket-client): Socket.IO connections on which both ends prove who they are, and every application event is a [BRC-103](https://brc.dev/103) signed message. A Go server accepts the TypeScript client, and the Go client talks to the TypeScript server, with no change on either side.

### Core Capabilities
- **Wire compatibility**: BRC-103 `AuthMessage` frames on the Socket.IO `authMessage` event; application events as signed `{eventName, data}` payloads, byte for byte as the TypeScript packages encode them
- **Server**: an `http.Handler` serving the WebSocket and polling transports, per-connection identity binding, signed broadcast, and session resume across reconnects
- **Client**: an eager mutual handshake on `Connect`, optional server identity pinning, and HTTPS/WSS everywhere except exact loopback hosts
- **Hardening**: the TypeScript packages' event-name, payload and structure limits in both directions, a handshake cap per connection, process-wide replay protection, and recovered handler panics

### Target Use Cases
MessageBox live delivery, wallet-to-service messaging, and any BSV service that needs to know which identity is on the other end of a socket.

<br/>

## 📦 Installation

**go-authsocket** requires a [supported release of Go](https://golang.org/doc/devel/release.html#policy).
```shell script
go get -u github.com/bsv-blockchain/go-authsocket
```

<br/>

## 📚 Documentation

- **API Reference** – Dive into the godocs at [pkg.go.dev/github.com/bsv-blockchain/go-authsocket](https://pkg.go.dev/github.com/bsv-blockchain/go-authsocket)
- **Usage Examples** – Run the [server](examples/server) and [client](examples/client) examples, or read the [testable examples](authsocket_example_test.go)
- **Benchmarks** – Check the latest numbers in the [benchmark results](#benchmark-results)
- **Test Suite** – Review the [end-to-end](authsocket_test.go), [server](server_test.go), [client](client_test.go), [wire-format](transport_test.go) and [fuzz](authsocket_fuzz_test.go) tests (powered by [`testify`](https://github.com/stretchr/testify))

### Protocol & wire format

Every frame is a BRC-103 `AuthMessage`, sent as a JSON object on the Socket.IO event `authMessage`. Byte fields (`payload`, `signature`) are JSON number arrays.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: Socket.IO CONNECT
    C->>S: authMessage: initialRequest (identityKey, initialNonce)
    S->>C: authMessage: initialResponse (identityKey, initialNonce, yourNonce, signature)
    Note over C,S: The server has signed the client's nonce. Connect returns.
    C->>S: authMessage: general (nonce, yourNonce, payload, signature)
    Note over S: The first signed event binds the connection to the client's identity.
    S->>C: authMessage: general (nonce, yourNonce, payload, signature)
```

An application event is the `payload` of a `general` message: the UTF-8 JSON

```json
{"eventName": "sendMessage", "data": {"body": "hello"}}
```

with `data` left out when there is none. On the wire:

```json
{
  "version": "0.1",
  "messageType": "general",
  "identityKey": "034f355bdcb7…075871aa",
  "nonce": "tfXIE5dNKe2zvh4BawiiUns2EZLLAMvTJrlhwRY6Tyo=",
  "yourNonce": "m+srDuAD4i1d4GnyhLcMjBA7h0CPiqo2MQG238K90Exbm7QBniG7QZyVcx67qEja",
  "payload": [123, 34, 101, 118, 101, 110, 116, 78, 97, 109, 101, 34, ...],
  "signature": [48, 68, 2, 32, ...]
}
```

Both sides apply the limits of `@bsv/authsocket-client` to every event they receive, and `Emit` refuses an event the other side would reject:

| Rule | Limit |
|------|-------|
| Event name | 1 to 256 UTF-8 bytes; not `_unknown`, `connect`, `connect_error`, `disconnect`, `disconnecting`, `newListener` or `removeListener`; no C0/C1 control or bidirectional formatting characters |
| Envelope | Valid UTF-8 JSON object with `eventName` and, optionally, `data`; nothing else |
| Payload size | `MaxEventPayloadBytes` (default 1 MiB), for the encoded bytes and for the TypeScript size estimate (24 bytes per number, 4 per literal, string and key lengths plus quotes) |
| Structure | Depth at most 64, at most 100,000 values, no `__proto__`, `constructor` or `prototype` keys, no `-0` or non-finite numbers |
| Handshakes | At most `MaxHandshakesPerConnection` (default 8) per connection |
| Socket.IO message | `MaxHTTPBufferSize` (default 1 MiB, the TypeScript server's default); a payload travels as a number array, up to four bytes per payload byte |

Byte slices in event data marshal as base64 strings with `encoding/json`. Use `authsocket.Bytes` for the number-array form a TypeScript `Uint8Array` takes.

### Server quick start

```go
srv, err := authsocket.NewServer(authsocket.ServerOptions{Wallet: serverWallet})
if err != nil {
    return err
}
defer srv.Close()

srv.OnConnection(func(s *authsocket.Socket) {
    _ = s.On("ping", func(data json.RawMessage) {
        // s.IdentityKey() is the client's verified identity.
        _ = s.Emit(context.Background(), "pong", data)
    })
    s.OnDisconnect(func(reason string) { log.Printf("%s left: %s", s.ID(), reason) })
})

mux := http.NewServeMux()
mux.Handle(srv.Path(), srv.Handler()) // "/socket.io/"
```

`srv.Emit(ctx, event, data)` signs one event to every authenticated connection. `Socket.Raw()` gives the Socket.IO socket, for rooms.

### Client quick start

```go
c, err := authsocket.NewClient("https://example.com", authsocket.ClientOptions{
    Wallet:                    clientWallet,
    ExpectedServerIdentityKey: serverKey, // optional pin
})
if err != nil {
    return err
}
defer c.Close()

_ = c.On("pong", func(data json.RawMessage) { log.Printf("pong: %s", data) })

if err = c.Connect(ctx); err != nil { // returns once both sides have authenticated
    return err
}

err = c.Emit(ctx, "ping", map[string]any{"n": 1})
```

The client differs from `@bsv/authsocket-client` in three ways:

- **Connect is eager.** The handshake runs in `Connect`, so a nil error means mutual authentication succeeded. TypeScript runs it on the first `emit`.
- **Emit returns errors.** `Emit` is synchronous and returns its error, rather than passing it to `OnError`. `OnError` gets only the errors that end an established connection.
- **No automatic reconnect.** After a disconnect, call `Connect` again. Handlers carry over, and the new connection runs a fresh handshake.

### Security model

- **Mutual authentication**: each side signs the other's nonce with its identity key during the handshake, and every later event is signed under that session.
- **Identity binding**: a server connection is bound to the first identity that signs an event on it, and a client connection to the server identity from its handshake. A signed message from any other identity drops the connection.
- **Pinning**: with `ExpectedServerIdentityKey`, `Connect` fails with `ErrServerIdentityMismatch` unless the server authenticates as that key.
- **TLS**: the client accepts `https` and `wss` URLs, and `http` and `ws` only on `localhost`, `127.0.0.1` and `[::1]`. A `TLSConfig` may add root CAs but cannot disable certificate verification.
- **Replay protection**: message and handshake nonces are claimed process-wide, so a frame captured on one connection is refused on any other.
- **Handshake cap**: an `initialRequest` is unsigned and costs the server a signature, so one connection may start at most `MaxHandshakesPerConnection` handshakes.
- **Session resume**: a client that reconnects within `SessionResumeWindow` (default 10 minutes) keeps its session, as `@bsv/authsocket` allows. Each connection looks sessions up by identity among its own only; another connection's session is reached only by its exact session nonce. A negative window disables resume.
- **Dropping**: a malformed frame, a rejected signature, an invalid event, an identity change or a handler panic drops the connection with a Socket.IO `DISCONNECT` (`io server disconnect`, which Socket.IO clients do not reconnect from) and is reported to `OnError` with its phase.

<br/>

<details>
<summary><strong><code>Development Build Commands</code></strong></summary>
<br/>

Get the [MAGE-X](https://github.com/mrz1836/mage-x) build tool for development:
```shell script
go install github.com/mrz1836/mage-x/cmd/magex@latest
```

View all build commands

```bash script
magex help
```

</details>

<details>
<summary><strong>Repository Features</strong></summary>
<br/>

This repository includes 25+ built-in features covering CI/CD, security, code quality, developer experience, and community tooling.

**[View the full Repository Features list →](.github/docs/repository-features.md)**

</details>

<details>
<summary><strong><code>Library Deployment</code></strong></summary>
<br/>

This project uses [goreleaser](https://github.com/goreleaser/goreleaser) for streamlined binary and library deployment to GitHub. To get started, install it via:

```bash
brew install goreleaser
```

The release process is defined in the [.goreleaser.yml](.goreleaser.yml) configuration file.


Then create and push a new Git tag using:

```bash
magex version:bump push=true bump=patch branch=main
```

This process ensures consistent, repeatable releases with properly versioned artifacts and citation metadata.

</details>

<details>
<summary><strong><code>Pre-commit Hooks</code></strong></summary>
<br/>

Set up the Go-Pre-commit System to run the same formatting, linting, and tests defined in [AGENTS.md](.github/AGENTS.md) before every commit:

```bash
go install github.com/mrz1836/go-pre-commit/cmd/go-pre-commit@latest
go-pre-commit install
```

The system is configured via modular environment files in [`.github/env/`](.github/env/README.md) and provides 17x faster execution than traditional Python-based pre-commit hooks. See the [complete documentation](http://github.com/mrz1836/go-pre-commit) for details.

</details>

<details>
<summary><strong>GitHub Workflows</strong></summary>
<br/>

All workflows are driven by modular configuration in [`.github/env/`](.github/env/README.md) — no YAML editing required.

**[View all workflows and the control center →](.github/docs/workflows.md)**

</details>

<details>
<summary><strong><code>Updating Dependencies</code></strong></summary>
<br/>

To update all dependencies (Go modules, linters, and related tools), run:

```bash
magex deps:update
```

This command ensures all dependencies are brought up to date in a single step, including Go modules and any tools managed by [MAGE-X](https://github.com/mrz1836/mage-x). It is the recommended way to keep your development environment and CI in sync with the latest versions.

</details>

<br/>

## 🧪 Examples & Tests

All unit tests and [examples](examples) run via [GitHub Actions](https://github.com/bsv-blockchain/go-authsocket/actions) and use [Go version 1.27.x](https://go.dev/doc/go1.27). View the [configuration file](.github/workflows/fortress.yml).

Run the example server, then the client, which pins the identity key the server logs:

```bash script
go run ./examples/server
go run ./examples/client -server-key <server identity key>
```

Run all tests (fast):

```bash script
magex test
```

Run all tests with race detector (slower):
```bash script
magex test:race
```

The wire-format tests replay a handshake and an event captured from `@bsv/sdk` 4.2.2 and `@bsv/authsocket-client` 2.1.11: the Go side decodes each frame, verifies the TypeScript signatures, and re-encodes the frames and the event payload byte for byte.

<br/>

## ⚡ Benchmarks

Run the Go [benchmarks](authsocket_benchmark_test.go):

```bash script
magex bench
```

<br/>

### Benchmark Results

| Benchmark Name                   | Iterations |     ns/op |    B/op | allocs/op |
|----------------------------------|-----------:|----------:|--------:|----------:|
| EncodeEnvelope                   |    167,138 |     7,033 |   4,326 |       108 |
| DecodeEnvelope                   |    168,360 |     7,266 |   4,296 |       108 |
| BytesMarshalJSON (1 KiB)         |    242,540 |     4,964 |   4,864 |         1 |
| BytesUnmarshalJSON (1 KiB)       |     36,204 |    33,015 |  26,268 |        14 |
| EmitRoundTrip (signed ping/pong) |        379 | 3,156,370 | 126,628 |     2,294 |

> The envelope benchmarks use a 550-byte MessageBox-style event. A round trip is a signed event from a Client and a signed reply from a Server over a local WebSocket: two signatures and two verifications dominate it.
> Performance benchmarks for the core functions in this library, executed on an Apple M1 Max (ARM64).

<br/>

## 🛠️ Code Standards
Read more about this Go project's [code standards](.github/CODE_STANDARDS.md).

<br/>

## 🤖 AI Usage & Assistant Guidelines
Read the [AI Usage & Assistant Guidelines](.github/tech-conventions/ai-compliance.md) for details on how AI is used in this project and how to interact with AI assistants.

<br/>

## 👥 Maintainers
| [<img src="https://github.com/mrz1836.png" height="50" width="50" alt="MrZ" />](https://github.com/mrz1836) | [<img src="https://github.com/sirdeggen.png" height="50" width="50" alt="Deggen" />](https://github.com/sirdeggen) |
|:-----------------------------------------------------------------------------------------------------------:|:------------------------------------------------------------------------------------------------------------------:|
|                                      [MrZ](https://github.com/mrz1836)                                      |                                      [Deggen](https://github.com/sirdeggen)                                       |

<br/>

## 🤝 Contributing
View the [contributing guidelines](.github/CONTRIBUTING.md) and please follow the [code of conduct](.github/CODE_OF_CONDUCT.md).

### How can I help?
All kinds of contributions are welcome :raised_hands:!
The most basic way to show your support is to star :star2: the project, or to raise issues :speech_balloon:.

[![Stars](https://img.shields.io/github/stars/bsv-blockchain/go-authsocket?label=Please%20like%20us&style=social&v=1)](https://github.com/bsv-blockchain/go-authsocket/stargazers)

<br/>

## 📝 License

[![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=flat&logo=springsecurity&logoColor=white)](LICENSE)
