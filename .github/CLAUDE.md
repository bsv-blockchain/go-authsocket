# CLAUDE.md

## 📦 Project Summary

**go-authsocket** is a Go port of @bsv/authsocket and @bsv/authsocket-client: Socket.IO connections on which both ends prove who they are, and every application event is a BRC-103 signed message. A Go server accepts the TypeScript client, and the Go client talks to the TypeScript server, with no change on either side.

### Core Capabilities
- **Wire compatibility**: BRC-103 `AuthMessage` frames on the Socket.IO `authMessage` event; application events as signed `{eventName, data}` payloads, byte for byte as the TypeScript packages encode them
- **Server**: an `http.Handler` serving the WebSocket and polling transports, per-connection identity binding, signed broadcast, and session resume across reconnects
- **Client**: an eager mutual handshake on `Connect`, optional server identity pinning, and HTTPS/WSS everywhere except exact loopback hosts
- **Hardening**: the TypeScript packages' event-name, payload and structure limits in both directions, a handshake cap per connection, process-wide replay protection, and recovered handler panics

### Target Use Cases
MessageBox live delivery, wallet-to-service messaging, and any BSV service that needs to know which identity is on the other end of a socket.

## 🤖 Welcome, Claude

This repository uses **`AGENTS.md`** as the single source of truth for:

* Coding conventions (naming, formatting, commenting, testing)
* Contribution workflows (branch prefixes, commit message style, PR templates)
* Release, CI, and dependency‑management policies
* Security reporting and governance links

> **TL;DR:** **Read `AGENTS.md` first.**
> All technical or procedural questions are answered there.

### Quick Checklist for Claude

1. **Study `AGENTS.md`**
   Make sure every automated change or suggestion respects those rules.
2. **Follow branch‑prefix and commit‑message standards**
   They drive Mergify auto‑labeling and CI gates.
3. **Never tag releases**
4. **Pass CI**
   Run `go fmt`, `goimports`, `go vet`, `staticcheck`, and `golangci‑lint` locally before opening a PR.

If you encounter conflicting guidance elsewhere, `AGENTS.md` wins.
Questions or ambiguities? Open a discussion or ping a maintainer instead of guessing.

Happy hacking!
