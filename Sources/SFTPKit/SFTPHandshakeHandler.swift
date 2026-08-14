//
//  SFTPHandshakeHandler.swift
//  sftp-kit
//
//  Waits for UserAuthSuccessEvent (fired by NIO-SSH after the server accepts
//  the client's credentials) before allowing the SFTP session channel to open.
//
//  Without this, sshHandler.createChannel is called immediately after the TCP
//  connection — before authentication has completed — and NIO-SSH 0.15 does
//  not reliably queue that request, causing chanPromise to hang indefinitely.
//
//  This mirrors the role of Citadel's ClientHandshakeHandler.
//

import NIOCore
import NIOSSH

/// A one-shot channel inbound handler that resolves `authenticated` when
/// NIO-SSH fires `UserAuthSuccessEvent` on the pipeline.
final class SFTPHandshakeHandler: ChannelInboundHandler, Sendable {
    typealias InboundIn = Any

    private let promise: EventLoopPromise<Void>

    /// A future that succeeds when the SSH session is fully authenticated.
    var authenticated: EventLoopFuture<Void> { promise.futureResult }

    init(eventLoop: EventLoop) {
        self.promise = eventLoop.makePromise(of: Void.self)
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is UserAuthSuccessEvent {
            promise.succeed(())
            // Remove ourselves from the pipeline — we're done. syncOperations
            // is safe here because userInboundEventTriggered is always called
            // on the channel's event loop.
            // Ignore the removal result — if the handler is already gone the
            // pipeline is shutting down, which is fine.
            _ = context.pipeline.syncOperations.removeHandler(context: context)
        }
        context.fireUserInboundEventTriggered(event)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        promise.fail(error)
        context.fireErrorCaught(error)
    }

    func channelInactive(context: ChannelHandlerContext) {
        promise.fail(ChannelError.ioOnClosedChannel)
        context.fireChannelInactive()
    }
}
