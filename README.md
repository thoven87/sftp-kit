# sftp-kit

Minimal SFTP v3 client built on [apple/swift-nio-ssh](https://github.com/apple/swift-nio-ssh).  
Swift 6 strict concurrency. Linux-first (runs on Cloud Run / Docker).

## Features

- Password and public-key (Ed25519 / P-256 / P-384 / P-521) authentication
- Host key pinning or accept-all (for UAT)
- **Streaming download** — `AsyncThrowingStream<ByteBuffer, Error>` at 32 KB/chunk; no OOM on large files
- Convenience `downloadBytes` for small files
- Upload and directory listing
- All actor-isolation work done; no `@preconcurrency`, minimal `@unchecked Sendable`

## Requirements

| | Minimum |
|---|---|
| Swift | 6.0 |
| macOS | 14 |
| Linux | Ubuntu 22.04 (or any distro with Swift 6+) |

## Installation

```swift
// Package.swift
.package(url: "https://github.com/thoven87/sftp-kit.git", from: "1.0.0"),

// target dependencies
.product(name: "SFTPKit", package: "sftp-kit"),
```

## Quick start

```swift
import SFTPKit

// Password auth
let client = SFTPClient(
    host: "sftp.example.com",
    port: 2222,
    authentication: .password(username: "myuser", password: "mypassword")
)

// Upload a file
try await client.upload(content: x12String, filename: "batch.x12", to: "inbox")

// List a directory
let files = try await client.listDirectory(atPath: "outbox")

// Stream a download — each chunk is 32 KB; never loads the whole file into memory
for try await chunk in client.download(filename: "response.271", from: "outbox") {
    process(chunk)           // write to disk, pipe to parser, etc.
}

// Convenience: collect everything for small files
let buf = try await client.downloadBytes(filename: "small.txt", from: "outbox")
let text = String(buffer: buf)
```

## Authentication

```swift
// Username + password
.password(username: "user", password: "pass")

// Ed25519 private key (preferred — generate once, store in Keychain / env)
let key = Curve25519.Signing.PrivateKey()
.ed25519(username: "user", privateKey: key)

// P-256 / P-384 / P-521 ECDSA
.p256(username: "user", privateKey: P256.Signing.PrivateKey())
.p384(username: "user", privateKey: P384.Signing.PrivateKey())
.p521(username: "user", privateKey: P521.Signing.PrivateKey())
```

### RSA

`apple/swift-nio-ssh` 0.15 does not expose a public protocol for registering custom key types — `NIOSSHPrivateKey` is a closed enum (Ed25519, P-256/P-384/P-521, Secure Enclave P-256 on Darwin).  
RSA auth requires either:

- A fork of swift-nio-ssh that adds `_CryptoExtras._RSA` conformances (no BigInt needed — BoringSSL handles the math)
- Asking the server admin to enable Ed25519 — all modern OpenSSH servers (7.6+) support it regardless of what their setup guides say

## Host key validation

```swift
// Accept any host key — test / UAT environments only
hostKeyValidation: .acceptAll

// Pin a specific known host key (production)
let knownKey = try NIOSSHPublicKey(openSSHPublicKey: "ssh-ed25519 AAAAC3Nza...")
hostKeyValidation: .pin(expected: knownKey)
```

## Design notes

**Fresh connection per call.**  
Each `upload`, `listDirectory`, or `download` call creates one SSH+SFTP connection and closes it on completion. This avoids stale-handle errors across long background-job intervals and simplifies lifecycle reasoning. For high-frequency callers, add connection pooling at the call site.

**Streaming download.**  
`download(filename:from:)` returns `AsyncThrowingStream<ByteBuffer, Error>`. The SSH connection stays alive for the duration of iteration. Cancel the sequence to close the connection early.

**Write errors.**  
Writes are fire-and-forget (`channel.write + flush` — no awaited future). Write errors surface as `SFTPError.connectionClosed` when the channel goes inactive, which propagates to any pending `waitX` continuation. This is the standard NIO SFTP pattern.

**`SFTPSession` methods are `nonisolated`.**  
All session methods (`sendOpen`, `sendWrite`, etc.) only access `let` properties (`channel`, `handler`) so they can be `nonisolated`. This eliminates unnecessary actor-hop suspensions on the hot path.

## Testing

```
swift test
```

The test suite covers:

| Suite | What it tests |
|---|---|
| `SFTPHostKeyValidation` | `acceptAll` / `pin` logic against real `NIOSSHPublicKey` comparison |
| `SFTPError propagation` | Error code/message preserved through async boundary; `connectionClosed` on inactive channel |
| `SFTPChannelHandler — frame parsing` | Every SFTP v3 message type (VERSION, STATUS, HANDLE, DATA, NAME), partial frame buffering, multiple in-flight request routing, ID counter monotonicity under concurrent access |

**Encoding / round-trip tests** require `NIOAsyncTestingChannel` (thread-safe event loop for async/await testing, from `NIOTestUtils`) or a real SFTP server. `EmbeddedEventLoop` is single-threaded and cannot safely be driven from a Swift concurrency Task. Encoding correctness is validated by integration tests against the target SFTP server.

## License

Apache 2.0
