//
//  SFTPClientIntegrationTests.swift
//  sftp-kit
//
//  Integration tests that exercise all three upload paths and the streaming download
//  against a real OpenSSH sshd process.
//
//  **Running locally:**
//    export SFTP_HOST=localhost SFTP_PORT=2222 SFTP_USER=testuser SFTP_PASS=testpass SFTP_DIR=upload
//    swift test --filter SFTPClientIntegrationTests
//
//  **CI:** These env vars are set automatically by the GitHub Actions workflow,
//  which spins up an OpenSSH server in the same container before running tests.
//  When the env vars are absent the tests return immediately (pass-as-skipped).
//

import Foundation
import NIOCore
import Testing

@testable import SFTPKit

// MARK: - Suite

@Suite("SFTPClient — Integration (requires live SFTP server)")
struct SFTPClientIntegrationTests {

  // ── Helpers ───────────────────────────────────────────────────────────────

  /// Reads connection parameters from env vars.  Returns nil when any required
  /// var is absent so every test can silently skip in local dev without a server.
  private func makeClient() -> SFTPClient? {
    let env = ProcessInfo.processInfo.environment
    guard
      let host = env["SFTP_HOST"],
      let user = env["SFTP_USER"],
      let pass = env["SFTP_PASS"]
    else { return nil }
    let port = Int(env["SFTP_PORT"] ?? "22") ?? 22
    return SFTPClient(
      host: host,
      port: port,
      authentication: .password(username: user, password: pass),
      hostKeyValidation: .acceptAll,  // test server — no pinning needed
      timeout: .seconds(30)
    )
  }

  /// The SFTP-relative directory to use for uploads/downloads.
  /// Defaults to "upload" to match the CI server setup.
  private var dir: String {
    ProcessInfo.processInfo.environment["SFTP_DIR"] ?? "upload"
  }

  // ── Tests ─────────────────────────────────────────────────────────────────

  @Test("String upload and download round-trip")
  func stringUploadDownloadRoundTrip() async throws {
    guard let client = makeClient() else { return }

    let content = "sftp-kit string round-trip \(UUID().uuidString)"
    let filename = "str-\(UUID().uuidString).txt"

    try await client.upload(content: content, filename: filename, to: dir)
    defer { Task { try? await client.removeFile(filename: filename, from: self.dir) } }

    let buf = try await client.downloadBytes(filename: filename, from: dir)
    #expect(String(buffer: buf) == content, "downloaded content must match uploaded content")
  }

  @Test("ByteBuffer upload and download round-trip")
  func byteBufferUploadDownloadRoundTrip() async throws {
    guard let client = makeClient() else { return }

    let content = "sftp-kit ByteBuffer round-trip \(UUID().uuidString)"
    var buffer = ByteBuffer(string: content)
    let filename = "buf-\(UUID().uuidString).txt"

    try await client.upload(buffer: buffer, filename: filename, to: dir)
    defer { Task { try? await client.removeFile(filename: filename, from: self.dir) } }

    let downloaded = try await client.downloadBytes(filename: filename, from: dir)
    buffer.moveReaderIndex(to: 0)
    #expect(downloaded == buffer, "downloaded ByteBuffer must match uploaded ByteBuffer")
  }

  @Test("Streaming upload and streaming download round-trip (> 32 KB payload)")
  func streamingUploadDownloadRoundTrip() async throws {
    guard let client = makeClient() else { return }

    // Build a payload larger than the 32 KB SFTP write-packet limit.
    let line = "streaming-test line with some padding to reach target size. "
    let payload = String(repeating: line, count: 600)  // ≈ 36 KB
    let payloadBytes = Array(payload.utf8)
    let filename = "stream-\(UUID().uuidString).txt"

    // Produce 40 KB source chunks (> 32 KB SFTP write limit) so each chunk
    // must be sub-divided into multiple SSH_FXP_WRITE packets inside the library.
    let chunkSize = 40_000
    let stream = AsyncThrowingStream<ByteBuffer, Error> { continuation in
      var offset = 0
      while offset < payloadBytes.count {
        let end = min(offset + chunkSize, payloadBytes.count)
        continuation.yield(ByteBuffer(bytes: Array(payloadBytes[offset..<end])))
        offset = end
      }
      continuation.finish()
    }

    try await client.upload(stream: stream, filename: filename, to: dir)
    defer { Task { try? await client.removeFile(filename: filename, from: self.dir) } }

    // Collect via the streaming download API.
    var result = ByteBuffer()
    for try await chunk in client.download(filename: filename, from: dir) {
      var c = chunk
      result.writeBuffer(&c)
    }

    #expect(
      String(buffer: result) == payload,
      "streamed download must exactly reconstruct the streamed upload"
    )
  }

  @Test("listDirectory returns uploaded filename")
  func listDirectoryContainsUploadedFile() async throws {
    guard let client = makeClient() else { return }

    let filename = "list-\(UUID().uuidString).txt"
    try await client.upload(content: "list test", filename: filename, to: dir)
    defer { Task { try? await client.removeFile(filename: filename, from: self.dir) } }

    let entries = try await client.listDirectory(atPath: dir)
    #expect(entries.contains(filename), "listing must include the just-uploaded file")
  }

  @Test("removeFile deletes the file from the server")
  func removeFileDeletesFromServer() async throws {
    guard let client = makeClient() else { return }

    let filename = "del-\(UUID().uuidString).txt"
    try await client.upload(content: "delete me", filename: filename, to: dir)
    try await client.removeFile(filename: filename, from: dir)

    let entries = try await client.listDirectory(atPath: dir)
    #expect(!entries.contains(filename), "removed file must not appear in directory listing")
  }
}
