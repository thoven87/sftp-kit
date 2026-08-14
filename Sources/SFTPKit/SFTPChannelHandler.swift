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
  private let _version = NIOLockedValueBox<CheckedContinuation<Void, any Error>?>(nil)
  private let _nextId = NIOLockedValueBox<UInt32>(1)

  // MARK: - Public API (called from SFTPSession actor)

  func nextId() -> UInt32 {
    _nextId.withLockedValue { id in
      defer { id &+= 1 }
      return id
    }
  }

  func waitVersion() async throws {
    try await withCheckedThrowingContinuation { cont in
      _version.withLockedValue { $0 = cont }
    }
  }

  func waitHandle(id: UInt32) async throws -> ByteBuffer {
    switch try await pending.wait(id: id) {
    case .handle(let h): return h
    case .status(let code, let msg): throw SFTPError.serverError(code: code, message: msg)
    default: throw SFTPError.unexpectedResponse
    }
  }

  func waitStatus(id: UInt32) async throws {
    switch try await pending.wait(id: id) {
    case .status(let code, let msg):
      guard code == FX_OK else { throw SFTPError.serverError(code: code, message: msg) }
    default: throw SFTPError.unexpectedResponse
    }
  }

  func waitData(id: UInt32) async throws -> ByteBuffer {
    switch try await pending.wait(id: id) {
    case .data(let buf): return buf
    case .status(let code, _) where code == FX_EOF: return ByteBuffer()
    case .status(let code, let msg): throw SFTPError.serverError(code: code, message: msg)
    default: throw SFTPError.unexpectedResponse
    }
  }

  func waitNames(id: UInt32) async throws -> [String] {
    switch try await pending.wait(id: id) {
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
      let cont = _version.withLockedValue { v -> (CheckedContinuation<Void, any Error>)? in
        let c = v
        v = nil
        return c
      }
      cont?.resume()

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
        // filename string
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
        // Assuming flags=0 (4-byte skip) is WRONG for IBM Sterling MFT and most
        // real servers, which set SIZE, UIDGID, PERMISSIONS, and ACMODTIME bits.
        // Parse properly so subsequent entries aren't misread. See RFC 4251 §7.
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
    let cont = _version.withLockedValue { v -> (CheckedContinuation<Void, any Error>)? in
      let c = v
      v = nil
      return c
    }
    cont?.resume(throwing: SFTPError.connectionClosed)
    context.fireChannelInactive()
  }

  func errorCaught(context: ChannelHandlerContext, error: any Error) {
    pending.failAll(with: error)
    let cont = _version.withLockedValue { v -> (CheckedContinuation<Void, any Error>)? in
      let c = v
      v = nil
      return c
    }
    cont?.resume(throwing: error)
    context.close(promise: nil)
  }
}

// MARK: - SFTP attribute helpers

/// Skip one SFTP v3 `ATTRS` block from `buf`.
///
/// SFTP v3 `ATTRS` is NOT a fixed-size field. The first 4 bytes are a flags word;
/// additional fields are present only when the corresponding flag bit is set:
///
/// | Bit  | Flag constant                    | Extra bytes                      |
/// |------|----------------------------------|----------------------------------|
/// | 0x01 | SSH_FILEXFER_ATTR_SIZE           | uint64 (8)                       |
/// | 0x02 | SSH_FILEXFER_ATTR_UIDGID         | uint32 uid + uint32 gid (8)      |
/// | 0x04 | SSH_FILEXFER_ATTR_PERMISSIONS    | uint32 (4)                       |
/// | 0x08 | SSH_FILEXFER_ATTR_ACMODTIME      | uint32 atime + uint32 mtime (8)  |
/// | 0x80000000 | SSH_FILEXFER_ATTR_EXTENDED | count + (string, string) pairs   |
///
/// IBM Sterling MFT sends attrs with at least PERMISSIONS (0x04)
/// set, and commonly SIZE | UIDGID | PERMISSIONS | ACMODTIME (0x0F) = 32 bytes total.
/// Assuming flags=0 (4-byte skip) causes subsequent `SSH_FXP_NAME` entries to be
/// parsed from the middle of the previous entry’s attrs — leading to corrupt name
/// lengths and a fatal `ByteBuffer` precondition crash.
///
/// Returns `false` if the buffer is too short to parse the full attrs block.
private func skipSFTPAttrs(_ buf: inout ByteBuffer) -> Bool {
    guard let flags = buf.readInteger(endianness: .big, as: UInt32.self) else { return false }
    if flags & 0x00000001 != 0 {          // SIZE: uint64
        guard buf.readableBytes >= 8 else { return false }
        buf.moveReaderIndex(forwardBy: 8)
    }
    if flags & 0x00000002 != 0 {          // UIDGID: uint32 uid + uint32 gid
        guard buf.readableBytes >= 8 else { return false }
        buf.moveReaderIndex(forwardBy: 8)
    }
    if flags & 0x00000004 != 0 {          // PERMISSIONS: uint32
        guard buf.readableBytes >= 4 else { return false }
        buf.moveReaderIndex(forwardBy: 4)
    }
    if flags & 0x00000008 != 0 {          // ACMODTIME: uint32 atime + uint32 mtime
        guard buf.readableBytes >= 8 else { return false }
        buf.moveReaderIndex(forwardBy: 8)
    }
    if flags & 0x80000000 != 0 {          // EXTENDED: count + (string, string) pairs
        guard let extCount = buf.readInteger(endianness: .big, as: UInt32.self) else { return false }
        for _ in 0..<extCount {
            guard let tLen = buf.readInteger(endianness: .big, as: UInt32.self),
                  Int(tLen) <= buf.readableBytes else { return false }
            buf.moveReaderIndex(forwardBy: Int(tLen))
            guard let dLen = buf.readInteger(endianness: .big, as: UInt32.self),
                  Int(dLen) <= buf.readableBytes else { return false }
            buf.moveReaderIndex(forwardBy: Int(dLen))
        }
    }
    return true
}

// MARK: - Pending request table

/// Thread-safe table of in-flight SFTP request continuations.
/// `Sendable` because `NIOLockedValueBox` provides isolation for all mutable state.
private final class PendingTable: Sendable {
  enum Response: Sendable {
    case handle(ByteBuffer)
    case status(UInt32, String)
    case data(ByteBuffer)
    case names([String])
  }

  private let box = NIOLockedValueBox<[UInt32: CheckedContinuation<Response, any Error>]>([:])

  func wait(id: UInt32) async throws -> Response {
    try await withCheckedThrowingContinuation { cont in
      box.withLockedValue { $0[id] = cont }
    }
  }

  func fulfill(id: UInt32, with response: Response) {
    box.withLockedValue { $0.removeValue(forKey: id) }?.resume(returning: response)
  }

  func failAll(with error: any Error) {
    let all = box.withLockedValue { table -> [(CheckedContinuation<Response, any Error>)] in
      let v = Array(table.values)
      table = [:]
      return v
    }
    for c in all { c.resume(throwing: error) }
  }
}
