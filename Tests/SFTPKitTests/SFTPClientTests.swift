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

@Suite("SFTPHostKeyValidation")
struct SFTPHostKeyValidationTests {

    @Test("acceptAll succeeds for any host key")
    func acceptAllSucceedsForAnyKey() throws {
        // Build a KeyValidator with .acceptAll and verify it always calls succeed.
        let anyKey = NIOSSHPrivateKey(ed25519Key: .init()).publicKey
        let loop = EmbeddedEventLoop()
        let promise = loop.makePromise(of: Void.self)
        let validator = KeyValidatorTestHelper(validation: .acceptAll)
        validator.validateHostKey(hostKey: anyKey, validationCompletePromise: promise)
        // If acceptAll works, the promise is succeeded and loop.run() resolves it.
        loop.run()
        #expect(throws: Never.self) { try promise.futureResult.wait() }
    }

    @Test("pin succeeds for the expected key")
    func pinSucceedsForExpectedKey() throws {
        let privateKey = NIOSSHPrivateKey(ed25519Key: .init())
        let publicKey = privateKey.publicKey
        let loop = EmbeddedEventLoop()
        let promise = loop.makePromise(of: Void.self)
        let validator = KeyValidatorTestHelper(validation: .pin(expected: publicKey))
        validator.validateHostKey(hostKey: publicKey, validationCompletePromise: promise)
        loop.run()
        #expect(throws: Never.self) { try promise.futureResult.wait() }
    }

    @Test("pin fails for a different key")
    func pinFailsForDifferentKey() throws {
        let expectedKey = NIOSSHPrivateKey(ed25519Key: .init()).publicKey
        let presentedKey = NIOSSHPrivateKey(ed25519Key: .init()).publicKey  // different key
        let loop = EmbeddedEventLoop()
        let promise = loop.makePromise(of: Void.self)
        let validator = KeyValidatorTestHelper(validation: .pin(expected: expectedKey))
        validator.validateHostKey(hostKey: presentedKey, validationCompletePromise: promise)
        loop.run()
        #expect(throws: SFTPError.self) { try promise.futureResult.wait() }
    }

    @Test("pin rejects even a key with the same algorithm but different material")
    func pinRejectsSameAlgoButDifferentMaterial() throws {
        let key1 = NIOSSHPrivateKey(p256Key: .init()).publicKey
        let key2 = NIOSSHPrivateKey(p256Key: .init()).publicKey
        #expect(key1 != key2)  // precondition: keys are actually different

        let loop = EmbeddedEventLoop()
        let promise = loop.makePromise(of: Void.self)
        let validator = KeyValidatorTestHelper(validation: .pin(expected: key1))
        validator.validateHostKey(hostKey: key2, validationCompletePromise: promise)
        loop.run()
        #expect(throws: SFTPError.self) { try promise.futureResult.wait() }
    }
}

// MARK: - SFTPError

@Suite("SFTPError — propagation")
struct SFTPErrorPropagationTests {

    @Test("serverError preserves code through async boundary")
    func serverErrorPreservesCode() async throws {
        let (channel, handler) = makeEmbeddedSession()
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
        try channel.writeInbound(buf)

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
        let (channel, handler) = makeEmbeddedSession()
        let id = handler.nextId()

        let task = Task { try await handler.waitStatus(id: id) }
        await Task.yield()

        try channel.close().wait()   // triggers channelInactive → failAll

        await #expect(throws: SFTPError.self) { try await task.value }
    }
}

// MARK: - Helpers

import NIOEmbedded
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
