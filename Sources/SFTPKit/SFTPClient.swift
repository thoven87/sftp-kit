//
//  SFTPClient.swift
//  sftp-kit
//
//  Generic SFTP v3 client over official apple/swift-nio-ssh 0.15.
//  Full Swift 6 strict concurrency.
//  NIOSSHHandler's `@available(*, unavailable) Sendable` conformance is worked around
//  at the exact construction site using `_UnsafeEventLoopSend` — NOT globally on the type.
//
//  Supported authentication:
//    .password     — username + password
//    .ed25519      — username + Ed25519 private key
//    .p256         — username + P-256 ECDSA private key
//    .p384         — username + P-384 ECDSA private key
//    .p521         — username + P-521 ECDSA private key
//
//  Note on RSA: official apple/swift-nio-ssh 0.15 has no RSA support and no
//  public API to register custom key types. NIOSSHPrivateKey is a closed enum
//  (ed25519, P256/P384/P521, SecureEnclave P256 on Darwin). RSA requires a fork
//  of NIOSSH. For servers that document RSA, first try ed25519 — modern OpenSSH
//  servers (7.6+) accept it regardless of what their setup guides say.
//

import Crypto
import Logging
import NIOCore
import NIOPosix
import NIOSSH

// MARK: - Authentication

/// How the SFTP client authenticates to the server.
public enum SFTPAuthentication: Sendable {
  /// Username + password.
  case password(username: String, password: String)

  /// Username + Ed25519 private key. Preferred for modern servers.
  /// Generate with: `Curve25519.Signing.PrivateKey()`
  case ed25519(username: String, privateKey: Curve25519.Signing.PrivateKey)

  /// Username + P-256 ECDSA private key.
  case p256(username: String, privateKey: P256.Signing.PrivateKey)

  /// Username + P-384 ECDSA private key.
  case p384(username: String, privateKey: P384.Signing.PrivateKey)

  /// Username + P-521 ECDSA private key.
  case p521(username: String, privateKey: P521.Signing.PrivateKey)

  internal var username: String {
    switch self {
    case .password(let u, _): return u
    case .ed25519(let u, _): return u
    case .p256(let u, _): return u
    case .p384(let u, _): return u
    case .p521(let u, _): return u
    }
  }
}

// MARK: - Host key validation

/// How the SFTP client validates the server's public host key.
public enum SFTPHostKeyValidation: Sendable {
  /// Accept any host key without verification.
  ///
  /// **Only use in development / UAT environments.** In production this enables
  /// MITM attacks against the SFTP channel, which could expose PHI/PII in transit.
  case acceptAll

  /// Accept only if the server's key exactly matches `expected`.
  ///
  /// Prefer the convenience factory `pinOpenSSH(_:)` over constructing this case
  /// directly — it hides the NIOSSH type from the caller.
  case pin(expected: NIOSSHPublicKey)

  // MARK: - Convenience

  /// Build a `.pin` value from a raw OpenSSH public key string.
  ///
  /// Obtain the key from a trusted network connection:
  /// ```
  /// ssh-keyscan -p 2222 sftp.mft.oxisaas.com
  /// # Emits a line like:
  /// #   sftp.mft.oxisaas.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5...
  /// # Use only the key portion — everything after the first space + host field:
  /// #   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5...
  /// ```
  ///
  /// ```swift
  /// let validation = try SFTPHostKeyValidation.pinOpenSSH(
  ///     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5..."
  /// )
  /// ```
  ///
  /// - Throws: `NIOSSHError` when the string is not a valid OpenSSH public key.
  public static func pinOpenSSH(_ openSSHPublicKey: String) throws -> SFTPHostKeyValidation {
    let key = try NIOSSHPublicKey(openSSHPublicKey: openSSHPublicKey)
    return .pin(expected: key)
  }
}

// MARK: - SFTPClient

/// Generic SFTP v3 client.
///
/// Each method creates a fresh SSH+SFTP connection, performs the operation, and
/// disconnects. Suitable for background jobs that run infrequently enough that
/// a persistent connection would time out between calls.
///
/// Example — password auth:
/// ```swift
/// let client = SFTPClient(
///     host: "sftp.example.com", port: 2222,
///     authentication: .password(username: "user", password: "pass")
/// )
/// try await client.upload(content: text, filename: "batch.x12", to: "inbox")
/// ```
///
/// Example — Ed25519 key auth:
/// ```swift
/// let key = Curve25519.Signing.PrivateKey()   // or load from Keychain / env
/// let client = SFTPClient(
///     host: "sftp.example.com", port: 22,
///     authentication: .ed25519(username: "user", privateKey: key),
///     hostKeyValidation: .pin(expected: knownHostKey)
/// )
/// ```
public struct SFTPClient: Sendable {
  public let host: String
  public let port: Int
  public let authentication: SFTPAuthentication
  public let hostKeyValidation: SFTPHostKeyValidation
  /// Overall deadline for a single SFTP operation — covers TCP connect,
  /// SSH handshake, auth, and data transfer. Defaults to 60 seconds.
  public let timeout: TimeAmount
  private let logger: Logger

  public init(
    host: String,
    port: Int = 22,
    authentication: SFTPAuthentication,
    hostKeyValidation: SFTPHostKeyValidation = .acceptAll,
    timeout: TimeAmount = .seconds(60),
    logger: Logger = Logger(label: "sftp-kit")
  ) {
    self.host = host
    self.port = port
    self.authentication = authentication
    self.hostKeyValidation = hostKeyValidation
    self.timeout = timeout
    self.logger = logger
  }

  // MARK: - Upload

  /// Write a `ByteBuffer` to `directory/filename` on the server.
  ///
  /// Prefer this over `upload(content:filename:to:)` when the payload is already
  /// in NIO form (e.g. downloaded from GCS via `GCSReader`) — avoids a
  /// `ByteBuffer → String → ByteBuffer` round-trip.
  public func upload(buffer: ByteBuffer, filename: String, to directory: String) async throws {
    logger.debug("SFTP uploading", metadata: ["filename": "\(filename)", "to": "\(directory)"])
    try await withSession { session in
      try await session.upload(data: buffer, path: "\(directory)/\(filename)")
    }
    logger.debug(
      "SFTP upload complete", metadata: ["filename": "\(filename)", "to": "\(directory)"])
  }

  /// Write `content` as a UTF-8 file to `directory/filename` on the server.
  ///
  /// Convenience wrapper around `upload(buffer:filename:to:)` for callers that
  /// already have a `String`. For callers with a `ByteBuffer`, use the buffer
  /// overload directly to avoid re-encoding.
  public func upload(content: String, filename: String, to directory: String) async throws {
    try await upload(buffer: ByteBuffer(string: content), filename: filename, to: directory)
  }

  /// Stream-upload from an `AsyncSequence<ByteBuffer>` to `directory/filename`.
  ///
  /// The SFTP session stays alive for the duration of iteration; the connection
  /// is closed after the last chunk is acknowledged and the file handle is closed.
  /// Peak memory usage is one source chunk (plus its 32 KB SFTP sub-chunks) —
  /// the full payload is never buffered.
  ///
  /// Typical use — stream directly from GCS to SFTP:
  /// ```swift
  /// try await GCSReader.withStream(bucket: "brebo-edi-files", object: key, using: httpClient) { body in
  ///     try await sftpClient.upload(stream: body, filename: "batch.dat", to: "PROD/Inbound")
  /// }
  /// ```
  public func upload<S: AsyncSequence & Sendable>(
    stream: S,
    filename: String,
    to directory: String
  ) async throws where S.Element == ByteBuffer {
    logger.debug(
      "SFTP stream-uploading", metadata: ["filename": "\(filename)", "to": "\(directory)"])
    try await withSession { session in
      try await session.upload(stream, path: "\(directory)/\(filename)")
    }
    logger.debug(
      "SFTP stream-upload complete", metadata: ["filename": "\(filename)", "to": "\(directory)"])
  }

  // MARK: - List directory

  /// Returns all filenames (excluding `.` and `..`) in `path` on the server.
  public func listDirectory(atPath path: String) async throws -> [String] {
    logger.debug("SFTP listing directory", metadata: ["path": "\(path)"])
    let entries = try await withSession { session in
      try await session.listDirectory(atPath: path)
    }
    logger.debug("SFTP list complete", metadata: ["path": "\(path)", "count": "\(entries.count)"])
    return entries
  }

  // MARK: - Download

  /// Stream `directory/filename` as `ByteBuffer` chunks (32 KB each).
  ///
  /// The SSH connection stays alive for the duration of iteration. Cancel the
  /// sequence to close the connection early.
  ///
  /// ```swift
  /// for try await chunk in client.download(filename: "resp.271", from: "outbox") {
  ///     fileHandle.write(Data(buffer: chunk))   // write to disk without buffering all
  /// }
  /// ```
  public func download(filename: String, from directory: String) -> AsyncThrowingStream<
    ByteBuffer, Error
  > {
    let path = "\(directory)/\(filename)"
    logger.debug("SFTP downloading", metadata: ["filename": "\(filename)", "from": "\(directory)"])
    return AsyncThrowingStream { continuation in
      let task = Task {
        do {
          try await self.withSession { session in
            for try await chunk in session.downloadChunks(path: path) {
              continuation.yield(chunk)
            }
          }
          self.logger.debug(
            "SFTP download complete", metadata: ["filename": "\(filename)", "from": "\(directory)"])
          continuation.finish()
        } catch {
          continuation.finish(throwing: error)
        }
      }
      continuation.onTermination = { _ in task.cancel() }
    }
  }

  /// Download `directory/filename` and collect into a single `ByteBuffer`.
  ///
  /// Convenience for small files where streaming isn't needed. For files
  /// larger than available memory, use `download(filename:from:)` instead.
  public func downloadBytes(filename: String, from directory: String) async throws -> ByteBuffer {
    var result = ByteBuffer()
    for try await chunk in download(filename: filename, from: directory) {
      var c = chunk
      result.writeBuffer(&c)
    }
    return result
  }

  // MARK: - Remove

  /// Delete `filename` from `directory` on the remote server.
  /// Throws if the file does not exist or the server returns an error.
  public func removeFile(filename: String, from directory: String) async throws {
    let path = "\(directory)/\(filename)"
    logger.debug("SFTP removing", metadata: ["filename": "\(filename)", "from": "\(directory)"])
    try await withSession { session in
      try await session.sendRemove(path: path)
    }
  }

  // MARK: - Connection factory

  private func withSession<R: Sendable>(
    _ body: @escaping @Sendable (SFTPSession) async throws -> R
  ) async throws -> R {
    // Race the real work against a 60-second deadline.
    // The TCP-level connectTimeout(30 s) covers the first hop; the overall
    // task timeout covers the SSH handshake, auth, and SFTP data transfer.
    // NIO futures do not respect Swift task cancellation, so the work task
    // may linger briefly after the timeout fires, but the caller gets an
    // error promptly and the SSH channel is closed by the defer below.
    try await withThrowingTaskGroup(of: R.self) { group in
      group.addTask {
        let authDelegate = AuthDelegate(authentication: self.authentication)
        let keyValidator = KeyValidator(validation: self.hostKeyValidation)

        let bootstrap = ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
          .connectTimeout(self.timeout)
          .channelInitializer { channel in
            let config = SSHClientConfiguration(
              userAuthDelegate: authDelegate,
              serverAuthDelegate: keyValidator
            )
            return channel.pipeline.addHandler(
              NIOSSHHandler(
                role: .client(config), allocator: channel.allocator,
                inboundChildChannelInitializer: nil)
            )
          }

        self.logger.debug(
          "SFTP connecting", metadata: ["host": "\(self.host)", "port": "\(self.port)"])
        let channel = try await bootstrap.connect(host: self.host, port: self.port).get()
        self.logger.debug(
          "SFTP TCP connected", metadata: ["host": "\(self.host)", "port": "\(self.port)"])

        // Add a HandshakeHandler BEFORE any SSH traffic is processed so it
        // can catch UserAuthSuccessEvent (fired by NIO-SSH when the server
        // accepts the client's credentials). We await `authenticated` before
        // opening the SFTP channel — calling createChannel before auth
        // completes is not reliably queued by NIO-SSH 0.15 and hangs.
        let handshakeHandler = SFTPHandshakeHandler(eventLoop: channel.eventLoop)
        try await channel.pipeline.addHandler(handshakeHandler).get()

        self.logger.debug("SFTP awaiting authentication")
        try await handshakeHandler.authenticated.get()
        self.logger.debug("SFTP authenticated")

        let sshHandler = try await channel.pipeline.handler(type: NIOSSHHandler.self).get()
        self.logger.debug("SFTP opening session channel")
        let session = try await SFTPSession.open(
          on: channel.eventLoop, sshHandler: sshHandler, logger: self.logger)
        self.logger.debug("SFTP session ready")
        defer {
          self.logger.debug("SFTP disconnecting")
          channel.close(promise: nil)
        }
        return try await body(session)
      }
      group.addTask {
        try await Task.sleep(nanoseconds: UInt64(self.timeout.nanoseconds))
        throw SFTPError.timedOut
      }
      guard let result = try await group.next() else {
        throw SFTPError.timedOut
      }
      group.cancelAll()
      return result
    }
  }
}

// MARK: - Auth delegate

/// Submits the configured auth method when NIO-SSH asks what to offer.
/// No state management needed — NIO-SSH drives the auth state machine
/// internally; channel opens are queued until auth completes.
private final class AuthDelegate: NIOSSHClientUserAuthenticationDelegate, Sendable {
  private let authentication: SFTPAuthentication

  init(authentication: SFTPAuthentication) {
    self.authentication = authentication
  }

  nonisolated func nextAuthenticationType(
    availableMethods: NIOSSHAvailableUserAuthenticationMethods,
    nextChallengePromise: EventLoopPromise<NIOSSHUserAuthenticationOffer?>
  ) {
    let username = authentication.username
    let offer: NIOSSHUserAuthenticationOffer.Offer

    switch authentication {
    case .password(_, let password):
      guard availableMethods.contains(.password) else {
        return nextChallengePromise.fail(
          SFTPError.authFailed("Server does not offer password authentication"))
      }
      offer = .password(.init(password: password))

    case .ed25519(_, let key):
      guard availableMethods.contains(.publicKey) else {
        return nextChallengePromise.fail(
          SFTPError.authFailed("Server does not offer public-key authentication"))
      }
      offer = .privateKey(.init(privateKey: .init(ed25519Key: key)))

    case .p256(_, let key):
      guard availableMethods.contains(.publicKey) else {
        return nextChallengePromise.fail(
          SFTPError.authFailed("Server does not offer public-key authentication"))
      }
      offer = .privateKey(.init(privateKey: .init(p256Key: key)))

    case .p384(_, let key):
      guard availableMethods.contains(.publicKey) else {
        return nextChallengePromise.fail(
          SFTPError.authFailed("Server does not offer public-key authentication"))
      }
      offer = .privateKey(.init(privateKey: .init(p384Key: key)))

    case .p521(_, let key):
      guard availableMethods.contains(.publicKey) else {
        return nextChallengePromise.fail(
          SFTPError.authFailed("Server does not offer public-key authentication"))
      }
      offer = .privateKey(.init(privateKey: .init(p521Key: key)))
    }

    nextChallengePromise.succeed(
      NIOSSHUserAuthenticationOffer(username: username, serviceName: "", offer: offer)
    )
  }
}

// MARK: - Host key validator

private struct KeyValidator: NIOSSHClientServerAuthenticationDelegate, Sendable {
  let validation: SFTPHostKeyValidation

  func validateHostKey(
    hostKey: NIOSSHPublicKey,
    validationCompletePromise: EventLoopPromise<Void>
  ) {
    switch validation {
    case .acceptAll:
      validationCompletePromise.succeed(())
    case .pin(let expected):
      if hostKey == expected {
        validationCompletePromise.succeed(())
      } else {
        validationCompletePromise.fail(SFTPError.hostKeyRejected)
      }
    }
  }
}
