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

// MARK: - Shared local result types (file-private; defined once, not per-call)

/// Outcome of atomically checking VersionLatch state before registering a continuation.
private enum VersionSettlement: Sendable {
  case succeeded
  case failed(any Error)
}

/// Outcome of atomically checking PendingTable state before registering a continuation.
private enum PendingOutcome: Sendable {
  case closed(any Error)
  case arrived(PendingTable.Response)
  case registered
}

// MARK: - VersionLatch

/// Single-use latch for the SSH_FXP_VERSION handshake response.
///
/// Three-state slot prevents two independent races:
///
/// **Flush-before-register race** (`fulfill` before `wait`):
///   `.arrived` is stored; `wait` picks it up and resumes without suspending.
///
/// **Pre-registration cancellation race** (cancellation before `wait` stores its slot):
///   `onCancel` fires while slot is nil and does nothing; then `wait` stores the
///   continuation and can hang indefinitely. Fixed by checking `Task.isCancelled`
///   immediately after registration and self-cancelling if the window was hit.
///
/// **Failure-before-wait race** (`fail` before `wait`):
///   Without a persistent failed state `fail` resets the slot to nil, so a
///   subsequent `wait` writes to an already-closed channel and blocks for the
///   outer timeout. `.failed` retains the error; `wait` resumes immediately.
private final class VersionLatch: Sendable {
  private enum Slot: Sendable {
    case pending(CheckedContinuation<Void, any Error>)
    case arrived
    case failed(any Error)
  }
  private let box = NIOLockedValueBox<Slot?>(nil)

  func wait(then action: @Sendable () -> Void) async throws {
    // Preflight: same pre-registration race as PendingTable.wait — onCancel fires
    // while the slot is nil, does nothing, then the body stores the continuation
    // and calls action() to flush SSH_FXP_INIT to an already-cancelled context.
    try Task.checkCancellation()
    try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, any Error>) in
        // Check for already-settled states (arrived / failed) atomically with registration.
        let settled = box.withLockedValue { slot -> VersionSettlement? in
          switch slot {
          case .arrived:        return .succeeded
          case .failed(let e): return .failed(e)
          case nil, .pending:  slot = .pending(cont); return nil
          }
        }
        switch settled {
        case .succeeded:       cont.resume()
        case .failed(let e):   cont.resume(throwing: e)
        case nil:
          // Slot registered. Now guard against the pre-registration cancellation
          // race: `onCancel` may have already fired (slot was nil at the time) and
          // done nothing. If the task is now cancelled we must self-cancel so the
          // continuation is not left suspended.
          if Task.isCancelled {
            // Try to claim our own slot before `onCancel` can race with us.
            let removed = box.withLockedValue { slot -> Bool in
              guard case .pending = slot else { return false }  // onCancel got there first
              slot = nil
              return true
            }
            if removed { cont.resume(throwing: CancellationError()) }
            // !removed → onCancel won the race and already resumed cont; do not touch it.
          } else {
            action()   // flush only after slot is registered
          }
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
      case .pending(let c): slot = nil; return c
      case nil: slot = .arrived; return nil   // wait not yet called
      case .arrived, .failed: return nil      // duplicate / already settled
      }
    }
    cont?.resume()
  }

  func fail(with error: any Error) {
    let cont = box.withLockedValue { slot -> CheckedContinuation<Void, any Error>? in
      if case .pending(let c) = slot { slot = nil; return c }
      // Retain the error so a subsequent wait() resumes immediately rather than
      // writing to the already-closed channel and waiting for the outer timeout.
      slot = .failed(error)
      return nil
    }
    cont?.resume(throwing: error)
  }
}

// MARK: - PendingTable

/// Thread-safe table of in-flight SFTP request continuations.
///
/// Fixes three races in the previous two-state design:
///
/// **Flush-before-register race**: `fulfill` fires before `wait` registers its slot.
///   `.arrived(r)` is stored; `wait` picks it up and resumes without suspending.
///
/// **Pre-registration cancellation race**: `onCancel` fires while the slot for `id`
///   is nil (task was cancelled before `wait` ran or between `withTaskCancellationHandler`
///   entering and the continuation being stored). `onCancel` does nothing; the continuation
///   is then stored and can hang indefinitely. Fixed: after registering, check
///   `Task.isCancelled` and self-cancel, carefully avoiding double-resume if `onCancel`
///   wins the same race.
///
/// **Failure-before-wait race**: `failAll` fires before `wait(id:)` is called.
///   Without a persistent closed state the table is empty after `failAll`, so a subsequent
///   `wait(id:)` writes to the closed channel and blocks for the outer timeout. Fixed:
///   `failAll` records `closedError`; `wait` checks it atomically with slot registration
///   and resumes immediately with that error.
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

  // All fields are individually Sendable (CheckedContinuation, any Error, Dictionary);
  private struct State: Sendable {
    var slots: [UInt32: Slot] = [:]
    var closedError: (any Error)? = nil
  }
  private let box = NIOLockedValueBox<State>(.init())

  /// Register the pending entry, call `action` (flush), then suspend until the response
  /// arrives, the channel is closed, or the task is cancelled.
  ///
  /// `action` is invoked synchronously inside `withCheckedThrowingContinuation` — after
  /// the continuation is stored — so a response cannot arrive before the entry exists.
  func wait(id: UInt32, then action: @Sendable () -> Void = {}) async throws -> Response {
    // Preflight: if the task is already cancelled, throw before touching the table.
    // Without this, onCancel fires while the slot is still absent, does nothing,
    // and the body then stores a continuation that can never be resumed — and
    // calls action() to flush a live packet to a channel whose reply will be ignored.
    try Task.checkCancellation()
    return try await withTaskCancellationHandler {
      try await withCheckedThrowingContinuation { cont in
        // Atomically check closed/arrived state and register.
        let outcome = box.withLockedValue { state -> PendingOutcome in
          if let e = state.closedError { return .closed(e) }
          if case .arrived(let r) = state.slots[id] {
            state.slots.removeValue(forKey: id)
            return .arrived(r)
          }
          state.slots[id] = .pending(cont)
          return .registered
        }
        switch outcome {
        case .closed(let e):   cont.resume(throwing: e)
        case .arrived(let r):  cont.resume(returning: r)
        case .registered:
          // Guard against the pre-registration cancellation race: `onCancel` may have
          // already fired (slot was absent) and done nothing. If the task is now cancelled
          // we self-cancel, carefully avoiding double-resume if `onCancel` got there first.
          if Task.isCancelled {
            let removed = box.withLockedValue { state -> Bool in
              guard case .pending = state.slots[id] else { return false }
              state.slots.removeValue(forKey: id)
              return true
            }
            if removed { cont.resume(throwing: CancellationError()) }
            // !removed → onCancel won the race and already resumed cont; do not touch it.
          } else {
            action()
          }
        }
      }
    } onCancel: {
      let cont = self.box.withLockedValue { state -> CheckedContinuation<Response, any Error>? in
        guard case .pending(let c) = state.slots.removeValue(forKey: id) else { return nil }
        return c
      }
      cont?.resume(throwing: CancellationError())
    }
  }

  func fulfill(id: UInt32, with response: Response) {
    let cont = box.withLockedValue { state -> CheckedContinuation<Response, any Error>? in
      switch state.slots[id] {
      case .pending(let c):
        state.slots.removeValue(forKey: id)
        return c
      case nil:
        // Continuation not yet registered — store response unless channel is already closed.
        if state.closedError == nil { state.slots[id] = .arrived(response) }
        return nil
      case .arrived:
        return nil  // duplicate fulfill — ignore
      }
    }
    cont?.resume(returning: response)
  }

  func failAll(with error: any Error) {
    let conts = box.withLockedValue { state -> [CheckedContinuation<Response, any Error>] in
      let cs = state.slots.values.compactMap { slot -> CheckedContinuation<Response, any Error>? in
        guard case .pending(let c) = slot else { return nil }
        return c
      }
      state.slots = [:]
      // Retain the error so future wait() calls resume immediately rather than
      // writing to the closed channel and blocking for the outer timeout.
      state.closedError = error
      return cs
    }
    for c in conts { c.resume(throwing: error) }
  }
}
