//
//  SFTPChannelHandler.swift
//  sftp-kit
//
//  NIO ChannelDuplexHandler that frames SFTP v3 wire messages and routes
//  responses to pending async continuations.
//
//  Why @unchecked Sendable on SFTPChannelHandler:
//  NIO channel handlers are called exclusively on one event loop (the channel's
//  assigned event loop), but the Swift type system cannot express this invariant.
//  All mutable state here is either:
//    (a) partialBuffer — only accessed from channelRead (event loop)
//    (b) pending/version — protected by NIOLockedValueBox (Sendable)
//  This is the standard NIO pattern for Swift 6; see the NIO migration guide.
//

import NIOConcurrencyHelpers
import NIOCore

// MARK: - SFTP message type IDs

private let FXP_VERSION: UInt8 = 2
private let FXP_STATUS: UInt8 = 101
private let FXP_HANDLE: UInt8 = 102
private let FXP_DATA: UInt8 = 103
private let FXP_NAME: UInt8 = 104

private let FX_OK: UInt32 = 0
private let FX_EOF: UInt32 = 1

// MARK: - SFTPChannelHandler

final class SFTPChannelHandler: ChannelDuplexHandler, @unchecked Sendable {
  typealias InboundIn = ByteBuffer
  typealias InboundOut = Never
  typealias OutboundIn = ByteBuffer
  typealias OutboundOut = ByteBuffer

  // ── State protected by event-loop isolation (partialBuffer) ────────────
  // Only `channelRead` and `channelInactive` access `partialBuffer`.
  // NIO guarantees these are called on the channel's event loop.
  private var partialBuffer: ByteBuffer?

  // ── State protected by NIOLockedValueBox (cross-isolation safe) ────────
  private let pending = PendingTable()
  private let _version = VersionLatch()
  private let _nextId = NIOLockedValueBox<UInt32>(1)

  // MARK: - Public API (called from SFTPSession actor)

  func nextId() -> UInt32 {
    _nextId.withLockedValue { id in
      defer { id &+= 1 }
      return id
    }
  }

  // MARK: - Wait methods (register before flushing)
  //
  // Each `wait*` method takes an `action` closure that is called synchronously
  // INSIDE `withCheckedThrowingContinuation` — after the pending entry is registered
  // but before the task suspends. This guarantees that the outbound packet is only
  // flushed once the response-routing entry exists, eliminating the flush-before-
  // register race where a fast server response could arrive before `fulfill` has
  // an entry to route it to (causing the response to be silently dropped and the
  // caller to hang indefinitely).

  /// Wait for the SFTP version handshake. Call `action` (flush) after registering.
  func waitVersion(then action: @Sendable () -> Void = {}) async throws {
    try await _version.wait(then: action)
  }

  func waitHandle(id: UInt32, then action: @Sendable () -> Void = {}) async throws -> ByteBuffer {
    switch try await pending.wait(id: id, then: action) {
    case .handle(let h): return h
    case .status(let code, let msg): throw SFTPError.serverError(code: code, message: msg)
    default: throw SFTPError.unexpectedResponse
    }
  }

  func waitStatus(id: UInt32, then action: @Sendable () -> Void = {}) async throws {
    switch try await pending.wait(id: id, then: action) {
    case .status(let code, let msg):
      guard code == FX_OK else { throw SFTPError.serverError(code: code, message: msg) }
    default: throw SFTPError.unexpectedResponse
    }
  }

  func waitData(id: UInt32, then action: @Sendable () -> Void = {}) async throws -> ByteBuffer {
    switch try await pending.wait(id: id, then: action) {
    case .data(let buf): return buf
    case .status(let code, _) where code == FX_EOF: return ByteBuffer()
    case .status(let code, let msg): throw SFTPError.serverError(code: code, message: msg)
    default: throw SFTPError.unexpectedResponse
    }
  }

  func waitNames(id: UInt32, then action: @Sendable () -> Void = {}) async throws -> [String] {
    switch try await pending.wait(id: id, then: action) {
    case .names(let ns): return ns
    case .status(let code, _) where code == FX_EOF: return []
    case .status(let code, let msg): throw SFTPError.serverError(code: code, message: msg)
    default: throw SFTPError.unexpectedResponse
    }
  }

  // MARK: - NIO inbound

  func channelRead(context: ChannelHandlerContext, data: NIOAny) {
    var incoming = unwrapInboundIn(data)

    if partialBuffer != nil {
      partialBuffer!.writeBuffer(&incoming)
    } else {
      partialBuffer = incoming
    }

    while var buf = partialBuffer {
      guard buf.readableBytes >= 4,
        let len = buf.getInteger(at: buf.readerIndex, endianness: .big, as: UInt32.self),
        buf.readableBytes >= 4 + Int(len)
      else { break }
      buf.moveReaderIndex(forwardBy: 4)
      partialBuffer = buf
      guard var msg = partialBuffer?.readSlice(length: Int(len)) else { break }
      dispatch(&msg)
    }
  }

  private func dispatch(_ buf: inout ByteBuffer) {
    guard let type = buf.readInteger(as: UInt8.self) else { return }
    switch type {
    case FXP_VERSION:
      _version.fulfill()

    case FXP_STATUS:
      guard let id = buf.readInteger(endianness: .big, as: UInt32.self),
        let code = buf.readInteger(endianness: .big, as: UInt32.self),
        let mLen = buf.readInteger(endianness: .big, as: UInt32.self),
        let mBytes = buf.readBytes(length: Int(mLen))
      else { return }
      pending.fulfill(id: id, with: .status(code, String(bytes: mBytes, encoding: .utf8) ?? ""))

    case FXP_HANDLE:
      guard let id = buf.readInteger(endianness: .big, as: UInt32.self),
        let hLen = buf.readInteger(endianness: .big, as: UInt32.self),
        let h = buf.readSlice(length: Int(hLen))
      else { return }
      pending.fulfill(id: id, with: .handle(h))

    case FXP_DATA:
      guard let id = buf.readInteger(endianness: .big, as: UInt32.self),
        let dLen = buf.readInteger(endianness: .big, as: UInt32.self),
        let d = buf.readSlice(length: Int(dLen))
      else { return }
      pending.fulfill(id: id, with: .data(d))

    case FXP_NAME:
      guard let id = buf.readInteger(endianness: .big, as: UInt32.self),
        let cnt = buf.readInteger(endianness: .big, as: UInt32.self)
      else { return }
      var names: [String] = []
      for _ in 0..<cnt {
        guard let nLen = buf.readInteger(endianness: .big, as: UInt32.self),
          Int(nLen) <= buf.readableBytes,
          let nBytes = buf.readBytes(length: Int(nLen))
        else { break }
        names.append(String(bytes: nBytes, encoding: .utf8) ?? "")
        // longname string (human-readable ls-style line) — skip entirely
        guard let lLen = buf.readInteger(endianness: .big, as: UInt32.self),
          Int(lLen) <= buf.readableBytes
        else { break }
        buf.moveReaderIndex(forwardBy: Int(lLen))
        // SFTP v3 ATTRS — conditional structure; flags word controls what follows.
        guard skipSFTPAttrs(&buf) else { break }
      }
      pending.fulfill(id: id, with: .names(names))

    default: break
    }
  }

  // MARK: - NIO outbound (pass through)

  func write(context: ChannelHandlerContext, data: NIOAny, promise: EventLoopPromise<Void>?) {
    context.write(data, promise: promise)
  }

  func flush(context: ChannelHandlerContext) { context.flush() }

  func channelInactive(context: ChannelHandlerContext) {
    partialBuffer = nil
    pending.failAll(with: SFTPError.connectionClosed)
    _version.fail(with: SFTPError.connectionClosed)
    context.fireChannelInactive()
  }

  func errorCaught(context: ChannelHandlerContext, error: any Error) {
    pending.failAll(with: error)
    _version.fail(with: error)
    context.close(promise: nil)
  }
}

// MARK: - SFTP attribute helpers

/// Skip one SFTP v3 `ATTRS` block from `buf`.
///
/// SFTP v3 `ATTRS` is NOT a fixed-size field. The first 4 bytes are a flags word;
/// additional fields are present only when the corresponding flag bit is set.
///
/// | Bit  | Flag constant                    | Extra bytes                      |
/// |------|----------------------------------|----------------------------------|
/// | 0x01 | SSH_FILEXFER_ATTR_SIZE           | uint64 (8)                       |
/// | 0x02 | SSH_FILEXFER_ATTR_UIDGID         | uint32 uid + uint32 gid (8)      |
/// | 0x04 | SSH_FILEXFER_ATTR_PERMISSIONS    | uint32 (4)                       |
/// | 0x08 | SSH_FILEXFER_ATTR_ACMODTIME      | uint32 atime + uint32 mtime (8)  |
/// | 0x80000000 | SSH_FILEXFER_ATTR_EXTENDED | count + (string, string) pairs   |
///
/// Returns `false` if the buffer is too short to parse the full attrs block.
private func skipSFTPAttrs(_ buf: inout ByteBuffer) -> Bool {
  guard let flags = buf.readInteger(endianness: .big, as: UInt32.self) else { return false }
  if flags & 0x0000_0001 != 0 {
    guard buf.readableBytes >= 8 else { return false }
    buf.moveReaderIndex(forwardBy: 8)
  }
  if flags & 0x0000_0002 != 0 {
    guard buf.readableBytes >= 8 else { return false }
    buf.moveReaderIndex(forwardBy: 8)
  }
  if flags & 0x0000_0004 != 0 {
    guard buf.readableBytes >= 4 else { return false }
    buf.moveReaderIndex(forwardBy: 4)
  }
  if flags & 0x0000_0008 != 0 {
    guard buf.readableBytes >= 8 else { return false }
    buf.moveReaderIndex(forwardBy: 8)
  }
  if flags & 0x8000_0000 != 0 {
    guard let extCount = buf.readInteger(endianness: .big, as: UInt32.self) else { return false }
    for _ in 0..<extCount {
      guard let tLen = buf.readInteger(endianness: .big, as: UInt32.self),
        Int(tLen) <= buf.readableBytes
      else { return false }
      buf.moveReaderIndex(forwardBy: Int(tLen))
      guard let dLen = buf.readInteger(endianness: .big, as: UInt32.self),
        Int(dLen) <= buf.readableBytes
      else { return false }
      buf.moveReaderIndex(forwardBy: Int(dLen))
    }
  }
  return true
}

// MARK: - VersionLatch

/// Single-use latch for the SSH_FXP_VERSION handshake response.
///
/// Two-state design prevents the flush-before-register race:
///   - `fulfill()` called before `wait()`:  stores `.arrived`; `wait()` resumes immediately.
///   - `wait()` called before `fulfill()`:  stores `.pending(cont)`; `fulfill()` resumes it.
private final class VersionLatch: Sendable {
  private enum Slot: Sendable {
    case pending(CheckedContinuation<Void, any Error>)
    case arrived
  }
  private let box = NIOLockedValueBox<Slot?>(nil)

  func wait(then action: @Sendable () -> Void) async throws {
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, any Error>) in
        let alreadyArrived = box.withLockedValue { slot -> Bool in
          if case .arrived = slot { return true }
          slot = .pending(cont)
          return false
        }
        if alreadyArrived {
          cont.resume()
        } else {
          action()  // flush after slot is registered
        }
      }
    } onCancel: {
      let cont = self.box.withLockedValue { slot -> CheckedContinuation<Void, any Error>? in
        guard case .pending(let c) = slot else { return nil }
        slot = nil
        return c
      }
      cont?.resume(throwing: CancellationError())
    }
  }

  func fulfill() {
    let cont = box.withLockedValue { slot -> CheckedContinuation<Void, any Error>? in
      switch slot {
      case .pending(let c):
        slot = nil
        return c
      case nil:
        slot = .arrived
        return nil  // wait not yet called
      case .arrived: return nil  // duplicate (ignore)
      }
    }
    cont?.resume()
  }

  func fail(with error: any Error) {
    let cont = box.withLockedValue { slot -> CheckedContinuation<Void, any Error>? in
      guard case .pending(let c) = slot else {
        slot = nil
        return nil
      }
      slot = nil
      return c
    }
    cont?.resume(throwing: error)
  }
}

// MARK: - PendingTable

/// Thread-safe table of in-flight SFTP request continuations.
///
/// Two-state design prevents the flush-before-register race (Bug 2):
///   - If `fulfill` fires before `wait` registers: stores `.arrived(r)`; `wait` resumes immediately.
///   - If `wait` registers before `fulfill`: stores `.pending(cont)`; `fulfill` resumes it.
///
/// `withTaskCancellationHandler` in `wait` makes every pending continuation cancellable
/// (Bug 4): when the enclosing task is cancelled the continuation is removed from the table
/// and resumed with `CancellationError`, unblocking the task so `defer` blocks run and the
/// SSH channel is properly closed.
private final class PendingTable: Sendable {
  enum Response: Sendable {
    case handle(ByteBuffer)
    case status(UInt32, String)
    case data(ByteBuffer)
    case names([String])
  }

  private enum Slot: Sendable {
    case pending(CheckedContinuation<Response, any Error>)
    case arrived(Response)
  }

  private let box = NIOLockedValueBox<[UInt32: Slot]>([:])

  /// Register the pending entry, call `action` (flush), then suspend until the response
  /// arrives or the task is cancelled.
  ///
  /// `action` is invoked synchronously inside `withCheckedThrowingContinuation` — after
  /// the continuation is stored — so a response cannot arrive before the entry exists.
  func wait(id: UInt32, then action: @Sendable () -> Void = {}) async throws -> Response {
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        let alreadyArrived = box.withLockedValue { table -> Response? in
          if case .arrived(let r) = table[id] {
            table.removeValue(forKey: id)
            return r
          }
          table[id] = .pending(cont)
          return nil
        }
        if let r = alreadyArrived {
          cont.resume(returning: r)  // response beat us; no suspension needed
        } else {
          action()  // flush only after slot is registered
        }
      }
    } onCancel: {
      let cont = self.box.withLockedValue { table -> CheckedContinuation<Response, any Error>? in
        guard case .pending(let c) = table.removeValue(forKey: id) else { return nil }
        return c
      }
      cont?.resume(throwing: CancellationError())
    }
  }

  func fulfill(id: UInt32, with response: Response) {
    let cont = box.withLockedValue { table -> CheckedContinuation<Response, any Error>? in
      switch table[id] {
      case .pending(let c):
        table.removeValue(forKey: id)
        return c
      case nil:
        // Continuation not yet registered — store response for pickup.
        table[id] = .arrived(response)
        return nil
      case .arrived:
        // Duplicate fulfill — ignore.
        return nil
      }
    }
    cont?.resume(returning: response)
  }

  func failAll(with error: any Error) {
    let conts = box.withLockedValue { table -> [CheckedContinuation<Response, any Error>] in
      let cs = table.values.compactMap { slot -> CheckedContinuation<Response, any Error>? in
        guard case .pending(let c) = slot else { return nil }
        return c
      }
      table = [:]
      return cs
    }
    for c in conts { c.resume(throwing: error) }
  }
}
