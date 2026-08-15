//
//  TestHelpers.swift
//  SFTPKitTests
//
//  Shared utilities used by both test files.
//

import NIOCore
import NIOEmbedded
@testable import SFTPKit

// MARK: - Big-endian encoding

func be32(_ v: UInt32) -> [UInt8] {
    [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
}

// MARK: - SFTP frame building

func sftpFrame(_ payload: [UInt8]) -> ByteBuffer {
    var buf = ByteBuffer()
    buf.writeInteger(UInt32(payload.count), endianness: .big)
    buf.writeBytes(payload)
    return buf
}

extension ByteBuffer {
    mutating func writeSFTPFrame(_ payload: [UInt8]) {
        writeInteger(UInt32(payload.count), endianness: .big)
        writeBytes(payload)
    }
}

// MARK: - SFTP response builders (SFTP v3 spec §7)

func statusOK(id: UInt32, msg: String = "") -> ByteBuffer {
    let m = Array(msg.utf8)
    return sftpFrame([101] + be32(id) + be32(0) + be32(UInt32(m.count)) + m)
}

func statusEOF(id: UInt32) -> ByteBuffer {
    sftpFrame([101] + be32(id) + be32(1) + be32(0))
}

func statusError(id: UInt32, code: UInt32, msg: String) -> ByteBuffer {
    let m = Array(msg.utf8)
    return sftpFrame([101] + be32(id) + be32(code) + be32(UInt32(m.count)) + m)
}

func handle(id: UInt32, bytes: [UInt8]) -> ByteBuffer {
    sftpFrame([102] + be32(id) + be32(UInt32(bytes.count)) + bytes)
}

func data(id: UInt32, bytes: [UInt8]) -> ByteBuffer {
    sftpFrame([103] + be32(id) + be32(UInt32(bytes.count)) + bytes)
}

func names(id: UInt32, entries: [String]) -> ByteBuffer {
    var payload: [UInt8] = [104] + be32(id) + be32(UInt32(entries.count))
    for name in entries {
        let b = Array(name.utf8)
        payload += be32(UInt32(b.count)) + b   // filename
        payload += be32(0)                       // longname (empty)
        payload += be32(0)                       // attrs flags=0
    }
    return sftpFrame(payload)
}

/// Build an SSH_FXP_NAME packet with realistic attrs (flags = 0x0F).
///
/// IBM Sterling MFT sends SIZE | UIDGID | PERMISSIONS | ACMODTIME for every
/// directory entry. Each entry's attrs block is 32 bytes:
///   4 bytes  flags (0x0000000F)
///   8 bytes  size  (uint64, set to 0)
///   4 bytes  uid   (uint32, set to 0)
///   4 bytes  gid   (uint32, set to 0)
///   4 bytes  permissions (uint32, set to 0o040755 for directories)
///   4 bytes  atime (uint32, set to 0)
///   4 bytes  mtime (uint32, set to 0)
func namesWithFullAttrs(id: UInt32, entries: [String]) -> ByteBuffer {
    let attrsFlags: UInt32 = 0x0000000F      // SIZE | UIDGID | PERMISSIONS | ACMODTIME
    // Total attrs = 4+8+4+4+4+4+4 = 32 bytes — broken into appends to avoid
    // compiler type-check timeout on long [UInt8] + [UInt8] + ... chains.
    var attrsBytes: [UInt8] = be32(attrsFlags)          // flags (4)
    attrsBytes += [0,0,0,0, 0,0,0,0]                   // size uint64 (8)
    attrsBytes += be32(0)                               // uid  (4)
    attrsBytes += be32(0)                               // gid  (4)
    attrsBytes += be32(0o040755)                        // permissions directory (4)
    attrsBytes += be32(0)                               // atime (4)
    attrsBytes += be32(0)                               // mtime (4)

    var payload: [UInt8] = [104] + be32(id) + be32(UInt32(entries.count))
    for name in entries {
        let longname = "drwxr-xr-x 1 0 0 0 Jan  1  1970 " + name
        let nb = Array(name.utf8)
        let lb = Array(longname.utf8)
        payload += be32(UInt32(nb.count)) + nb   // filename
        payload += be32(UInt32(lb.count)) + lb   // longname
        payload += attrsBytes                    // full attrs (32 bytes)
    }
    return sftpFrame(payload)
}

func versionResponse(_ v: UInt32 = 3) -> ByteBuffer {
    sftpFrame([2] + be32(v))
}

// MARK: - Channel factory
//
// Uses NIOAsyncTestingChannel + NIOAsyncTestingEventLoop instead of
// EmbeddedChannel + EmbeddedEventLoop.
//
// EmbeddedEventLoop is NOT thread-safe: it panics when accessed from a different
// OS thread than the one that created it.  Swift Testing's async executor can
// resume a coroutine on any cooperative thread after each `await`, so every
// EmbeddedEventLoop operation after the first `await Task.yield()` hits that
// check and prints the "NIO API misuse" error.
//
// NIOAsyncTestingEventLoop is designed for exactly this scenario — it is
// thread-safe and correct inside Swift concurrency contexts.

func makeEmbeddedSession() async throws -> (NIOAsyncTestingChannel, SFTPChannelHandler) {
    let handler = SFTPChannelHandler()
    let channel = NIOAsyncTestingChannel()
    try await channel.pipeline.addHandler(handler).get()
    return (channel, handler)
}

func makeSessionWithChannel() async throws -> (NIOAsyncTestingChannel, SFTPChannelHandler, SFTPSession) {
    let handler = SFTPChannelHandler()
    let channel = NIOAsyncTestingChannel()
    try await channel.pipeline.addHandler(handler).get()
    let session = SFTPSession(channel: channel, handler: handler)
    return (channel, handler, session)
}

// MARK: - Read outbound

func readOutbound(_ channel: NIOAsyncTestingChannel) async throws -> [UInt8] {
    var all: [UInt8] = []
    while let buf = try await channel.readOutbound(as: ByteBuffer.self) {
        all += buf.readableBytesView
    }
    return all
}
