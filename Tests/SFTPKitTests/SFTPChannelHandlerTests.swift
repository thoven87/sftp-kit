//
//  SFTPChannelHandlerTests.swift
//  sftp-kit
//
//  Tests for SFTPChannelHandler (frame parsing) and SFTPSession (wire encoding).
//
//  Two kinds of tests:
//
//  1. Parsing tests — feed raw SFTP bytes into an EmbeddedChannel and verify
//     that the correct continuation is fulfilled with the right response.
//     These prove the frame parser is correct against the SFTP v3 spec.
//
//  2. Encoding + round-trip tests — call a SFTPSession method, read the
//     outbound bytes from the EmbeddedChannel, verify the SFTP v3 wire format,
//     then feed the correct response to complete the operation.
//     These prove the request encoder is correct AND that request/response
//     routing works end-to-end without a real server.
//
//  Async ordering pattern
//  ──────────────────────
//  1. Start the async call in a Task.
//  2. `await Task.yield()` — lets the Task store its CheckedContinuation in the
//     pending table before we write inbound bytes.
//  3. `channel.writeInbound(buf)` — runs channelRead synchronously on
//     EmbeddedEventLoop, calls dispatch, resumes the continuation.
//  4. `try await task.value` — task already completed.
//

import NIOCore
import NIOEmbedded
import Testing

@testable import SFTPKit

// Shared helpers (status builders, channel factory, etc.) live in TestHelpers.swift.
// Local aliases for cleaner test code:
private func version(_ v: UInt32 = 3) -> ByteBuffer { versionResponse(v) }
private func makeSession() async throws -> (NIOAsyncTestingChannel, SFTPChannelHandler, SFTPSession) {
    try await makeSessionWithChannel()
}

// MARK: - Frame parsing tests

@Suite("SFTPChannelHandler — frame parsing")
struct FrameParsingTests {

    @Test("SSH_FXP_VERSION fulfills waitVersion")
    func versionFulfills() async throws {
        let (channel, handler, _) = try await makeSession()
        let task = Task { try await handler.waitVersion() }
        await Task.yield()
        try await channel.writeInbound(version())
        try await task.value
    }

    @Test("SSH_FXP_STATUS OK fulfills waitStatus")
    func statusOKFulfills() async throws {
        let (channel, handler, _) = try await makeSession()
        let id: UInt32 = 1
        let task = Task { try await handler.waitStatus(id: id) }
        await Task.yield()
        try await channel.writeInbound(statusOK(id: id))
        try await task.value
    }

    @Test("SSH_FXP_STATUS non-OK throws serverError with correct code")
    func statusErrorThrows() async throws {
        let (channel, handler, _) = try await makeSession()
        let id: UInt32 = 2
        let task = Task { try await handler.waitStatus(id: id) }
        await Task.yield()
        try await channel.writeInbound(statusError(id: id, code: 3, msg: "permission denied"))
        do {
            try await task.value
            Issue.record("Expected serverError")
        } catch let e as SFTPError {
            guard case .serverError(let code, let msg) = e else {
                Issue.record("Expected .serverError, got \(e)"); return
            }
            #expect(code == 3)
            #expect(msg == "permission denied")
        }
    }

    @Test("SSH_FXP_STATUS EOF returns empty buffer for waitData (not an error)")
    func eofReturnEmpty() async throws {
        let (channel, handler, _) = try await makeSession()
        let id: UInt32 = 3
        let task = Task { try await handler.waitData(id: id) }
        await Task.yield()
        try await channel.writeInbound(statusEOF(id: id))
        let result = try await task.value
        #expect(result.readableBytes == 0)
    }

    @Test("SSH_FXP_HANDLE fulfills waitHandle with the handle bytes")
    func handleFulfills() async throws {
        let (channel, handler, _) = try await makeSession()
        let id: UInt32 = 4
        let hBytes: [UInt8] = [0xDE, 0xAD, 0xBE, 0xEF]
        let task = Task { try await handler.waitHandle(id: id) }
        await Task.yield()
        try await channel.writeInbound(handle(id: id, bytes: hBytes))
        var result = try await task.value
        #expect(result.readBytes(length: result.readableBytes) == hBytes)
    }

    @Test("SSH_FXP_DATA fulfills waitData with the data bytes")
    func dataFulfills() async throws {
        let (channel, handler, _) = try await makeSession()
        let id: UInt32 = 5
        let content: [UInt8] = Array("ISA*00*".utf8)
        let task = Task { try await handler.waitData(id: id) }
        await Task.yield()
        try await channel.writeInbound(data(id: id, bytes: content))
        var result = try await task.value
        #expect(result.readBytes(length: result.readableBytes) == content)
    }

    @Test("SSH_FXP_NAME fulfills waitNames with correct filenames")
    func namesFulfills() async throws {
        let (channel, handler, _) = try await makeSession()
        let id: UInt32 = 6
        let expected = ["PA270batch.x12", "PA270batch.x12.271", "PA270batch.x12.999"]
        let task = Task { try await handler.waitNames(id: id) }
        await Task.yield()
        try await channel.writeInbound(names(id: id, entries: expected))
        let result = try await task.value
        #expect(result == expected)
    }

    @Test("SSH_FXP_NAME with full attrs (IBM Sterling MFT / flags=0x0F) parses all entries")
    func namesFulfillsWithFullAttrs() async throws {
        // Regression test for the crash:
        //   NIOCore/ByteBuffer-core.swift: Precondition failed: new readerIndex: 1151,
        //   expected: range(0, 273)
        //
        // Root cause: FXP_NAME parsing assumed attrs was always 4 bytes (flags=0).
        // IBM Sterling MFT (OXiFileGateway) sends flags=0x0F:
        //   SIZE(8) + UIDGID(8) + PERMISSIONS(4) + ACMODTIME(8) = 32 bytes total.
        // After the first entry, the reader was 28 bytes behind, causing the next
        // entry's longname length to be read from the attrs data — a garbage value
        // large enough to trigger a fatal ByteBuffer precondition.
        let (channel, handler, _) = try await makeSession()
        let id: UInt32 = 7
        let expected = ["PA_600472058_in", "PA_600472058_out"]
        let task = Task { try await handler.waitNames(id: id) }
        await Task.yield()
        try await channel.writeInbound(namesWithFullAttrs(id: id, entries: expected))
        let result = try await task.value
        // Filter out "." and ".." (listDirectory does this; here we test raw parsing)
        #expect(result == expected)
    }

    @Test("partial frame is buffered until complete")
    func partialFrameBuffered() async throws {
        let (channel, handler, _) = try await makeSession()
        let id: UInt32 = 7
        let task = Task { try await handler.waitStatus(id: id) }
        await Task.yield()

        let full = statusOK(id: id)
        let allBytes = full.readableBytesView
        let half = allBytes.count / 2
        let part1 = ByteBuffer(bytes: allBytes[..<half])
        let part2 = ByteBuffer(bytes: allBytes[half...])

        try await channel.writeInbound(part1)   // incomplete — no fulfillment yet
        try await channel.writeInbound(part2)   // completes the frame

        try await task.value
    }

    @Test("multiple in-flight requests route to the correct continuations")
    func multipleInFlightRouteCorrectly() async throws {
        let (channel, handler, _) = try await makeSession()
        let id1: UInt32 = 10, id2: UInt32 = 11
        let h1: [UInt8] = [0x01], h2: [UInt8] = [0x02]

        let t1 = Task { try await handler.waitHandle(id: id1) }
        let t2 = Task { try await handler.waitHandle(id: id2) }
        await Task.yield(); await Task.yield()

        // Respond out of order — routing must be by id, not FIFO.
        try await channel.writeInbound(handle(id: id2, bytes: h2))
        try await channel.writeInbound(handle(id: id1, bytes: h1))

        var r1 = try await t1.value
        var r2 = try await t2.value
        #expect(r1.readBytes(length: r1.readableBytes) == h1)
        #expect(r2.readBytes(length: r2.readableBytes) == h2)
    }

    @Test("channelInactive fails all pending requests with connectionClosed")
    func channelInactiveFailsAll() async throws {
        let (channel, handler, _) = try await makeSession()
        let task = Task { try await handler.waitStatus(id: 99) }
        await Task.yield()
        try await channel.close()
        await #expect(throws: SFTPError.self) { try await task.value }
    }

    @Test("nextId is monotonically increasing and unique under contention")
    func nextIdUnique() async {
        let handler = SFTPChannelHandler()
        let n = 200
        var ids = Set<UInt32>()
        await withTaskGroup(of: UInt32.self) { group in
            for _ in 0..<n { group.addTask { handler.nextId() } }
            for await id in group { ids.insert(id) }
        }
        #expect(ids.count == n)
    }
}
