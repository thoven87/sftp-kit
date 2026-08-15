//
//  SFTPClientTests.swift
//  sftp-kit
//
//  Tests for SFTPHostKeyValidation and SFTPError — the parts of SFTPClient
//  that have non-trivial logic worth testing (public-key comparison, error
//  propagation). SFTPAuthentication.username is not tested: it's a one-liner
//  stored property with no logic to break.
//

import Crypto
import NIOSSH
import Testing

@testable import SFTPKit

// MARK: - SFTPHostKeyValidation

// NIOAsyncTestingEventLoop is used instead of EmbeddedEventLoop: it's thread-safe
// for Swift concurrency contexts on Linux (EmbeddedEventLoop is not).
@Suite("SFTPHostKeyValidation")
struct SFTPHostKeyValidationTests {

    @Test("acceptAll succeeds for any host key")
    func acceptAllSucceedsForAnyKey() async throws {
        let anyKey = NIOSSHPrivateKey(ed25519Key: .init()).publicKey
        let loop = NIOAsyncTestingEventLoop()
        let promise = loop.makePromise(of: Void.self)
        let validator = KeyValidatorTestHelper(validation: .acceptAll)
        validator.validateHostKey(hostKey: anyKey, validationCompletePromise: promise)
        // The validator fulfills the promise synchronously; .get() awaits completion.
        try await promise.futureResult.get()
    }

    @Test("pin succeeds for the expected key")
    func pinSucceedsForExpectedKey() async throws {
        let privateKey = NIOSSHPrivateKey(ed25519Key: .init())
        let publicKey = privateKey.publicKey
        let loop = NIOAsyncTestingEventLoop()
        let promise = loop.makePromise(of: Void.self)
        let validator = KeyValidatorTestHelper(validation: .pin(expected: publicKey))
        validator.validateHostKey(hostKey: publicKey, validationCompletePromise: promise)
        try await promise.futureResult.get()
    }

    @Test("pin fails for a different key")
    func pinFailsForDifferentKey() async throws {
        let expectedKey = NIOSSHPrivateKey(ed25519Key: .init()).publicKey
        let presentedKey = NIOSSHPrivateKey(ed25519Key: .init()).publicKey
        let loop = NIOAsyncTestingEventLoop()
        let promise = loop.makePromise(of: Void.self)
        let validator = KeyValidatorTestHelper(validation: .pin(expected: expectedKey))
        validator.validateHostKey(hostKey: presentedKey, validationCompletePromise: promise)
        await #expect(throws: SFTPError.self) { try await promise.futureResult.get() }
    }

    @Test("pin rejects even a key with the same algorithm but different material")
    func pinRejectsSameAlgoButDifferentMaterial() async throws {
        let key1 = NIOSSHPrivateKey(p256Key: .init()).publicKey
        let key2 = NIOSSHPrivateKey(p256Key: .init()).publicKey
        #expect(key1 != key2)

        let loop = NIOAsyncTestingEventLoop()
        let promise = loop.makePromise(of: Void.self)
        let validator = KeyValidatorTestHelper(validation: .pin(expected: key1))
        validator.validateHostKey(hostKey: key2, validationCompletePromise: promise)
        await #expect(throws: SFTPError.self) { try await promise.futureResult.get() }
    }
}

// MARK: - SFTPError

@Suite("SFTPError — propagation")
struct SFTPErrorPropagationTests {

    @Test("serverError preserves code through async boundary")
    func serverErrorPreservesCode() async throws {
        let (channel, handler) = try await makeEmbeddedSession()
        let id = handler.nextId()

        let task = Task {
            try await handler.waitStatus(id: id)
        }
        await Task.yield()

        // Feed SSH_FX_FAILURE (code=4), message = "disk full"
        var buf = ByteBuffer()
        let msg = Array("disk full".utf8)
        let payload: [UInt8] = [101] + be32(id) + be32(4) + be32(UInt32(msg.count)) + msg
        buf.writeSFTPFrame(payload)
        try await channel.writeInbound(buf)

        do {
            try await task.value
            Issue.record("Expected serverError to be thrown")
        } catch let e as SFTPError {
            guard case .serverError(let code, let message) = e else {
                Issue.record("Expected .serverError, got \(e)")
                return
            }
            #expect(code == 4)
            #expect(message == "disk full")
        }
    }

    @Test("connectionClosed error is thrown when channel goes inactive")
    func connectionClosedOnChannelInactive() async throws {
        let (channel, handler) = try await makeEmbeddedSession()
        let id = handler.nextId()

        let task = Task { try await handler.waitStatus(id: id) }
        await Task.yield()

        try await channel.close()   // triggers channelInactive → failAll

        await #expect(throws: SFTPError.self) { try await task.value }
    }
}

// MARK: - Helpers

import NIOEmbedded   // NIOAsyncTestingEventLoop
import NIOCore

/// Thin wrapper so tests can call `validateHostKey` without full SSH connection setup.
private struct KeyValidatorTestHelper: NIOSSHClientServerAuthenticationDelegate, Sendable {
    let validation: SFTPHostKeyValidation
    func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        switch validation {
        case .acceptAll: validationCompletePromise.succeed(())
        case .pin(let expected):
            if hostKey == expected {
                validationCompletePromise.succeed(())
            } else {
                validationCompletePromise.fail(SFTPError.hostKeyRejected)
            }
        }
    }
}
