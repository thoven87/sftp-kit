//
//  SFTPSession.swift
//  sftp-kit
//
//  Actor-based SFTP session. All operations send SFTP v3 wire messages and
//  await their responses via CheckedContinuation stored in the handler's
//  NIOLockedValueBox-backed pending table.
//
//  Architecture — keeping NIO internal, Swift concurrency at the boundary:
//
//  The factory follows the same pattern as PostgresNIO and swift-valkey:
//    1. `_openFuture()` — private, returns `EventLoopFuture<SFTPSession>`.
//       All NIO channel operations (createChannel, triggerUserOutboundEvent)
//       run inside an `eventLoop.execute { }` block and are chained with
//       `assumeIsolated().flatMap {}` which does NOT require `@Sendable`
//       callbacks, so non-Sendable types like `NIOSSHHandler` stay safe.
//    2. `open()` — public `async throws` API. Calls `_openFuture().get()`
//       to bridge to Swift concurrency, then does the SFTP-level handshake
//       (application protocol, not NIO-level).
//
//  The one unavoidable Sendable crossing: `NIOSSHHandler` must be passed
//  into `eventLoop.execute { }` which requires `@Sendable`. We use
//  `_UnsafeEventLoopSend` — identical in effect to NIO's `NIOLoopBound`
//  minus the construction-site event-loop precondition (we construct it
//  from async context, not from the event loop). The value is ONLY accessed
//  inside the `execute` callback, on the event loop, satisfying
//  `NIOSSHHandler`'s threading contract.
//
//  Internal visibility on `init`, `sendOpen`, etc. lets the test suite create
//  sessions with EmbeddedChannel and inspect/feed wire bytes directly, without
//  requiring a real SSH server.
//

import Logging
import NIOCore
import NIOSSH

// MARK: - Internal helpers

/// Transfers a non-Sendable value across a `@Sendable` event-loop closure.
///
/// The value is only read inside `eventLoop.execute { }` — on the event loop —
/// which is exactly the threading contract we need. This is the one-and-only
/// unsafe transfer in sftp-kit; everything after uses `assumeIsolated()`.
/// Wraps a non-Sendable value to cross a `@Sendable` boundary that is provably
/// safe because the value is only ever accessed from the channel's event loop.
/// Used exactly twice in sftp-kit: once to pass NIOSSHHandler into `eventLoop.execute`
/// in `SFTPSession._openFuture`, and once to pass it into `channelInitializer`
/// in `SFTPClient.withSession` — both of which run on the channel's own event loop.
struct _UnsafeEventLoopSend<T>: @unchecked Sendable {
  let value: T
}

/// Bidirectional SSH ↔ ByteBuffer adapter for SFTP child channels.
///
/// NIO-SSH child channels deliver inbound data as `SSHChannelData` and expect
/// outbound writes to be `SSHChannelData`. This handler adapts both directions
/// so that `SFTPChannelHandler` (which uses plain `ByteBuffer`) works without
/// knowing about SSH framing.
///
/// Pattern taken from `NIOSSHClient/ExecHandler.swift`.
private final class SSHChannelDataAdapter: ChannelDuplexHandler, @unchecked Sendable {
  typealias InboundIn = SSHChannelData  // from NIO-SSH child channel
  typealias InboundOut = ByteBuffer  // to SFTPChannelHandler
  typealias OutboundIn = ByteBuffer  // from SFTPChannelHandler
  typealias OutboundOut = SSHChannelData  // to NIO-SSH child channel

  func channelRead(context: ChannelHandlerContext, data: NIOAny) {
    let sshData = unwrapInboundIn(data)
    guard case .byteBuffer(let buf) = sshData.data else { return }
    context.fireChannelRead(wrapInboundOut(buf))
  }

  func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
    let buf = unwrapOutboundIn(data)
    context.write(
      wrapOutboundOut(SSHChannelData(type: .channel, data: .byteBuffer(buf))),
      promise: promise
    )
  }
}

// MARK: - SFTPSession

actor SFTPSession {
  private let channel: Channel
  let handler: SFTPChannelHandler  // internal: readable in tests

  init(channel: Channel, handler: SFTPChannelHandler) {
    self.channel = channel
    self.handler = handler
  }

  // MARK: - Factory

  /// Internal: pure `EventLoopFuture` chain — all NIO operations on the event loop.
  ///
  /// `assumeIsolated()` gives non-`@Sendable` `flatMap` callbacks so we can
  /// freely capture `NIOSSHHandler` (and any other non-Sendable type) after
  /// the single `_UnsafeEventLoopSend` crossing at `eventLoop.execute`.
  private static func _openFuture(
    on eventLoop: EventLoop,
    sshHandler: NIOSSHHandler,
    logger: Logger
  ) -> EventLoopFuture<SFTPSession> {
    let sessionPromise = eventLoop.makePromise(of: SFTPSession.self)
    let channelHandler = SFTPChannelHandler()

    // Only `_UnsafeEventLoopSend` usage in the entire library:
    // carries `NIOSSHHandler` across the @Sendable execute boundary.
    let _ssh = _UnsafeEventLoopSend(value: sshHandler)

    eventLoop.execute {
      // ── From here all code runs on the event loop ──────────────────
      // `assumeIsolated()` asserts event-loop isolation and returns an
      // `Isolated` wrapper whose `flatMap` / `map` callbacks are NOT
      // required to be `@Sendable`.

      let chanPromise = eventLoop.makePromise(of: Channel.self)
      logger.debug("SFTP requesting SSH session channel")
      _ssh.value.createChannel(chanPromise) { chan, _ in
        chan.pipeline.addHandlers(SSHChannelDataAdapter(), channelHandler)
      }

      chanPromise.futureResult
        .assumeIsolated()
        .flatMap { sftpChannel -> EventLoopFuture<SFTPSession> in
          logger.debug("SFTP SSH session channel opened, requesting SFTP subsystem")
          let subPromise = sftpChannel.eventLoop.makePromise(of: Void.self)
          sftpChannel.triggerUserOutboundEvent(
            SSHChannelRequestEvent.SubsystemRequest(
              subsystem: "sftp", wantReply: true),
            promise: subPromise
          )
          // map returns Isolated<SFTPSession>; use the regular
          // EventLoopFuture.map for the Isolated → EventLoopFuture
          // conversion (SFTPSession is Sendable as an actor).
          return subPromise.futureResult.map {
            SFTPSession(channel: sftpChannel, handler: channelHandler)
          }
        }
        .whenComplete { sessionPromise.completeWith($0) }
    }

    return sessionPromise.futureResult
  }

  /// Public `async` API: bridges `_openFuture` to Swift concurrency,
  /// then performs the SFTP-level handshake (application protocol).
  static func open(
    on eventLoop: EventLoop,
    sshHandler: NIOSSHHandler,
    logger: Logger = Logger(label: "sftp-kit")
  ) async throws -> SFTPSession {
    let session = try await _openFuture(on: eventLoop, sshHandler: sshHandler, logger: logger).get()
    logger.debug("SFTP subsystem active, performing handshake")
    try await session.handshake()
    logger.debug("SFTP handshake complete")
    return session
  }

  // MARK: - Handshake

  nonisolated func handshake() async throws {
    var buf = allocBuf(capacity: 4 + 1 + 4, allocator: channel.allocator)
    writeLen(&buf, 5)
    buf.writeInteger(UInt8(1))  // SSH_FXP_INIT
    writeU32(&buf, 3)  // version 3
    // Register before flush: waitVersion calls action (flush) after the
    // version-latch entry is stored, preventing the response-before-register race.
    let ch = channel
    let pkt = buf  // let-copy: @Sendable closure cannot capture var
    try await handler.waitVersion(then: {
      ch.write(pkt, promise: nil)
      ch.flush()
    })
  }

  // MARK: - Upload

  nonisolated func upload(data: ByteBuffer, path: String) async throws {
    let id = handler.nextId()
    let handle = try await sendOpen(id: id, path: path, flags: 0x1A)  // write|create|trunc
    // ⚠️  Do NOT use defer+Task here. The SSH channel is closed by withSession's defer
    // immediately after this function returns. A background Task races with that close
    // and IBM Sterling MFT (and many SFTP servers) discard the file unless it receives
    // an explicit SSH_FXP_CLOSE *before* the SSH channel closes.
    // Always await sendClose synchronously before returning.
    do {
      var offset: UInt64 = 0
      var remaining = data
      while remaining.readableBytes > 0 {
        let n = min(32_000, remaining.readableBytes)
        // readSlice does not copy storage — it advances the reader index and
        // returns a view sharing the same backing buffer (CoW).
        guard let chunk = remaining.readSlice(length: n) else { break }
        try await sendWrite(handle: handle, offset: offset, data: chunk)
        offset += UInt64(n)
      }
    } catch {
      try? await sendClose(handle: handle)  // best-effort close on write failure
      throw error
    }
    try await sendClose(handle: handle)  // must complete before caller returns
  }

  /// Streaming upload — consumes `stream` chunk-by-chunk without buffering the
  /// entire payload in memory.  Each source chunk is automatically sub-divided
  /// into ≤32 KB SFTP write packets as required by the SFTP v3 spec.
  ///
  /// The `await sendWrite` on every packet provides natural backpressure:
  /// the next chunk is not pulled from `stream` until the previous packet has
  /// been acknowledged, so peak memory is bounded to one source chunk at a time.
  ///
  /// Caller must NOT detach a `Task` — the same close-before-channel-close
  /// rule as `upload(data:)` applies here.
  /// `sending` (not `& Sendable`) — the sequence is consumed once by this function
  /// and never shared. Callers do not need the type to globally conform to `Sendable`;
  /// they only need to transfer ownership at the call site.
  nonisolated func upload<S: AsyncSequence>(
    _ stream: sending S,
    path: String
  ) async throws where S.Element == ByteBuffer {
    let id = handler.nextId()
    let handle = try await sendOpen(id: id, path: path, flags: 0x1A)
    do {
      var offset: UInt64 = 0
      for try await chunk in stream {
        // Sub-chunk each source buffer to the SFTP 32 KB per-write limit.
        var remaining = chunk
        while remaining.readableBytes > 0 {
          let n = min(32_000, remaining.readableBytes)
          guard let subchunk = remaining.readSlice(length: n) else { break }
          try await sendWrite(handle: handle, offset: offset, data: subchunk)
          offset += UInt64(n)
        }
      }
      // An AsyncSequence signals cancellation by returning nil from next() rather
      // than throwing (notably AsyncThrowingStream). The for-try-await loop then
      // exits normally even though only a truncated file was written. Detect this
      // and fail so a partial upload is never reported as success.
      if Task.isCancelled {
        try? await sendClose(handle: handle)
        throw CancellationError()
      }
    } catch {
      try? await sendClose(handle: handle)
      throw error
    }
    try await sendClose(handle: handle)
  }

  // MARK: - List directory

  nonisolated func listDirectory(atPath path: String) async throws -> [String] {
    let id = handler.nextId()
    let handle = try await sendOpenDir(id: id, path: path)
    // Same rule as upload: await sendClose before returning so the dir handle
    // is properly closed before the SSH channel closes.
    var names: [String] = []
    do {
      while true {
        let batch = try await sendReadDir(handle: handle)
        if batch.isEmpty { break }
        names.append(contentsOf: batch)
      }
    } catch {
      try? await sendClose(handle: handle)
      throw error
    }
    try await sendClose(handle: handle)
    return names.filter { $0 != "." && $0 != ".." && !$0.hasPrefix(".") }
  }

  // MARK: - Download (streaming)

  nonisolated func downloadChunks(path: String) -> AsyncThrowingStream<ByteBuffer, Error> {
    AsyncThrowingStream { continuation in
      let task = Task {
        // Declare handle outside the do block so the error path can close it.
        var handle: ByteBuffer? = nil
        do {
          let id = self.handler.nextId()
          handle = try await self.sendOpen(id: id, path: path, flags: 0x01)
          var offset: UInt64 = 0
          while !Task.isCancelled {
            let chunk = try await self.sendRead(
              handle: handle!, offset: offset, length: 32_768
            )
            guard chunk.readableBytes > 0 else { break }
            offset += UInt64(chunk.readableBytes)
            continuation.yield(chunk)
          }
          try? await self.sendClose(handle: handle!)
          continuation.finish()
        } catch {
          // Best-effort close in a fresh unstructured Task so the close request
          // is not immediately interrupted by the parent task’s cancellation.
          // The SSH channel teardown (withSession defer) may race, but try? tolerates that.
          if let h = handle {
            let session = self
            Task { try? await session.sendClose(handle: h) }
          }
          continuation.finish(throwing: error)
        }
      }
      continuation.onTermination = { _ in task.cancel() }
    }
  }

  // MARK: - Wire requests (internal for testability)
  //
  // Every send method follows the same pattern:
  //   1. Allocate and encode the outbound packet (no I/O yet).
  //   2. Call handler.wait*(id:, then: { channel.write + flush }) which:
  //        a. Registers the pending continuation in the table.
  //        b. THEN executes the closure (writes + flushes the packet).
  //        c. Suspends until the response arrives or the task is cancelled.
  //
  // Step (b) happens after (a), eliminating the flush-before-register race
  // where a server response could arrive before the pending entry exists and
  // be silently dropped (leaving the caller suspended indefinitely).
  //
  // Encoding uses writeBuffer / writeString instead of readBytes -> [UInt8] -> writeBytes
  // to avoid the intermediate [UInt8] allocation and double copy (Bug 1).

  nonisolated func sendOpen(id: UInt32, path: String, flags: UInt32) async throws -> ByteBuffer {
    let payLen = 1 + 4 + 4 + path.utf8.count + 4 + 4
    var buf = allocBuf(capacity: 4 + payLen, allocator: channel.allocator)
    writeLen(&buf, payLen)
    buf.writeInteger(UInt8(3))  // SSH_FXP_OPEN
    writeU32(&buf, id)
    writeSFTPString(&buf, path)  // 4-byte length prefix + UTF-8 bytes, no [UInt8] copy
    writeU32(&buf, flags)
    writeU32(&buf, 0)
    let ch = channel
    let pkt = buf
    return try await handler.waitHandle(id: id) {
      ch.write(pkt, promise: nil)
      ch.flush()
    }
  }

  nonisolated func sendOpenDir(id: UInt32, path: String) async throws -> ByteBuffer {
    let payLen = 1 + 4 + 4 + path.utf8.count
    var buf = allocBuf(capacity: 4 + payLen, allocator: channel.allocator)
    writeLen(&buf, payLen)
    buf.writeInteger(UInt8(11))  // SSH_FXP_OPENDIR
    writeU32(&buf, id)
    writeSFTPString(&buf, path)
    let ch = channel
    let pkt = buf
    return try await handler.waitHandle(id: id) {
      ch.write(pkt, promise: nil)
      ch.flush()
    }
  }

  nonisolated func sendClose(handle: ByteBuffer) async throws {
    let id = handler.nextId()
    let payLen = 1 + 4 + 4 + handle.readableBytes
    var buf = allocBuf(capacity: 4 + payLen, allocator: channel.allocator)
    writeLen(&buf, payLen)
    buf.writeInteger(UInt8(4))  // SSH_FXP_CLOSE
    writeU32(&buf, id)
    writeSFTPBuffer(&buf, handle)  // direct ByteBuffer → ByteBuffer, no [UInt8]
    let ch = channel
    let pkt = buf
    try await handler.waitStatus(id: id) {
      ch.write(pkt, promise: nil)
      ch.flush()
    }
  }

  /// Zero-copy write: encodes handle and data directly into the outbound ByteBuffer
  /// via `writeBuffer`, avoiding the `readBytes → [UInt8] → writeBytes` path that
  /// allocated an intermediate array and incurred two copies per 32 KB packet.
  nonisolated func sendWrite(handle: ByteBuffer, offset: UInt64, data: ByteBuffer) async throws {
    let id = handler.nextId()
    let payLen = 1 + 4 + 4 + handle.readableBytes + 8 + 4 + data.readableBytes
    var buf = allocBuf(capacity: 4 + payLen, allocator: channel.allocator)
    writeLen(&buf, payLen)
    buf.writeInteger(UInt8(6))  // SSH_FXP_WRITE
    writeU32(&buf, id)
    writeSFTPBuffer(&buf, handle)
    writeU64(&buf, offset)
    writeSFTPBuffer(&buf, data)
    let ch = channel
    let pkt = buf
    try await handler.waitStatus(id: id) {
      ch.write(pkt, promise: nil)
      ch.flush()
    }
  }

  nonisolated func sendRead(handle: ByteBuffer, offset: UInt64, length: UInt32) async throws
    -> ByteBuffer
  {
    let id = handler.nextId()
    let payLen = 1 + 4 + 4 + handle.readableBytes + 8 + 4
    var buf = allocBuf(capacity: 4 + payLen, allocator: channel.allocator)
    writeLen(&buf, payLen)
    buf.writeInteger(UInt8(5))  // SSH_FXP_READ
    writeU32(&buf, id)
    writeSFTPBuffer(&buf, handle)
    writeU64(&buf, offset)
    writeU32(&buf, length)
    let ch = channel
    let pkt = buf
    return try await handler.waitData(id: id) {
      ch.write(pkt, promise: nil)
      ch.flush()
    }
  }

  /// SSH_FXP_REMOVE (opcode 13) — delete a file by absolute path.
  nonisolated func sendRemove(path: String) async throws {
    let id = handler.nextId()
    let payLen = 1 + 4 + 4 + path.utf8.count
    var buf = allocBuf(capacity: 4 + payLen, allocator: channel.allocator)
    writeLen(&buf, payLen)
    buf.writeInteger(UInt8(13))  // SSH_FXP_REMOVE
    writeU32(&buf, id)
    writeSFTPString(&buf, path)
    let ch = channel
    let pkt = buf
    try await handler.waitStatus(id: id) {
      ch.write(pkt, promise: nil)
      ch.flush()
    }
  }

  nonisolated func sendReadDir(handle: ByteBuffer) async throws -> [String] {
    let id = handler.nextId()
    let payLen = 1 + 4 + 4 + handle.readableBytes
    var buf = allocBuf(capacity: 4 + payLen, allocator: channel.allocator)
    writeLen(&buf, payLen)
    buf.writeInteger(UInt8(12))  // SSH_FXP_READDIR
    writeU32(&buf, id)
    writeSFTPBuffer(&buf, handle)
    let ch = channel
    let pkt = buf
    return try await handler.waitNames(id: id) {
      ch.write(pkt, promise: nil)
      ch.flush()
    }
  }

}

// MARK: - Encoding helpers

/// Allocate an outbound packet buffer using the channel’s own allocator.
/// Prefer `channel.allocator` over a fresh `ByteBufferAllocator()` so NIO can
/// apply event-loop-specific pool configuration if the platform supports it.
private func allocBuf(capacity: Int, allocator: ByteBufferAllocator) -> ByteBuffer {
  allocator.buffer(capacity: capacity)
}

private func writeLen(_ buf: inout ByteBuffer, _ n: Int) {
  buf.writeInteger(UInt32(n), endianness: .big)
}

private func writeU32(_ buf: inout ByteBuffer, _ v: UInt32) {
  buf.writeInteger(v, endianness: .big)
}

private func writeU64(_ buf: inout ByteBuffer, _ v: UInt64) {
  buf.writeInteger(v, endianness: .big)
}

/// Encode an SFTP length-prefixed string without materialising an intermediate [UInt8].
/// SFTP strings are: uint32 length + raw bytes.
private func writeSFTPString(_ buf: inout ByteBuffer, _ s: String) {
  writeU32(&buf, UInt32(s.utf8.count))
  buf.writeString(s)
}

/// Encode an SFTP length-prefixed byte sequence directly from a ByteBuffer.
/// Single memcpy into the outbound buffer — no intermediate [UInt8] allocation.
private func writeSFTPBuffer(_ buf: inout ByteBuffer, _ src: ByteBuffer) {
  var s = src  // take a mutable copy of the value (ByteBuffer is a struct)
  writeU32(&buf, UInt32(s.readableBytes))
  buf.writeBuffer(&s)
}
