package org.givashot.reality.handler

import io.netty.buffer.ByteBuf
import io.netty.channel.*
import io.netty.handler.timeout.IdleStateHandler
import io.netty.util.AttributeKey
import org.givashot.reality.RealityServer.Companion.CONNECTION_NUM_KEY
import org.givashot.reality.authentication.AuthResult
import org.givashot.reality.authentication.Authenticator
import org.givashot.reality.buffer.NettyTlsByteBufAllocator
import org.givashot.reality.buffer.transferToByteBuf
import org.givashot.reality.buffer.transferToCompositeBuffer
import org.givashot.reality.config.Buffer
import org.givashot.reality.crypto.applyAuthKeySignature
import org.givashot.reality.fallback.FallbackHandlerFactory
import org.givashot.reality.fallback.HandshakeRecordProfile
import org.givashot.reality.handler.VlessDuplexHandler.Companion.LOG_TARGET_KEY
import org.givashot.tls.ServerProfile
import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.connection.TlsClientEvent
import org.givashot.tls.connection.TlsCommand
import org.givashot.tls.connection.TlsConnection
import org.givashot.tls.connection.TlsUsageException
import org.givashot.tls.handshake.EncryptedExtensionsData
import org.givashot.tls.state.TlsState
import org.slf4j.Logger
import org.slf4j.LoggerFactory

class RealityTlsConnectionHandler(
    private val authenticator: Authenticator,
    private val handshakeRecordProfile: HandshakeRecordProfile,
    private val fallbackHandlerFactory: FallbackHandlerFactory,
    private val proxyBufferConfig: Buffer.Config
) : ChannelDuplexHandler(), TlsOuterEncryptionBypass {

    companion object {
        private val CLOSE_CAUSE_KEY = AttributeKey.valueOf<Throwable>("CLOSE_CAUSE_KEY")
    }

    // Created once the channel's allocator is known (handlerAdded), so the TLS module's record reassembly and
    // AEAD buffers are backed by this connection's pooled/direct memory instead of JVM heap arrays.
    private lateinit var tlsConnection: TlsConnection
    private lateinit var allocator: NettyTlsByteBufAllocator

    private var context: ChannelHandlerContext? = null
    private var initByteBuf: ByteBuf? = null
    private var authenticated = false
    private var switchedToFallback = false

    // Each direction leaves TLS on its own, irreversibly.
    private var inboundPassthrough = false
    private var outboundPassthrough = false

    private var connLogger: Logger? = null
    private var connTargetLogger: Logger? = null

    private val logger: Logger
        get() {
            return if (connTargetLogger != null) {
                connTargetLogger!!
            } else {
                if (context!!.channel().hasAttr(LOG_TARGET_KEY)) {
                    connLogger = null
                    connTargetLogger = LoggerFactory.getLogger(
                        "#${context!!.channel().attr(CONNECTION_NUM_KEY).get()}" +
                            "#${context!!.channel().attr(LOG_TARGET_KEY).get()}#TlsHandler"
                    )
                    connTargetLogger!!
                } else {
                    if (connLogger == null) {
                        connLogger =
                            LoggerFactory.getLogger("#${context!!.channel().attr(CONNECTION_NUM_KEY).get()}#TlsHandler")
                    }
                    connLogger!!
                }
            }
        }

    override fun stopDecrypting() {
        inboundPassthrough = true
    }

    override fun stopEncrypting() {
        outboundPassthrough = true
    }

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        context = ctx
        allocator = NettyTlsByteBufAllocator(ctx.alloc())
        tlsConnection = TlsConnection.create(ServerProfile(allocator = allocator))
    }

    override fun channelRead(ctx: ChannelHandlerContext, input: Any) {
        if (input !is ByteBuf) {
            ctx.fireChannelRead(input)
            return
        }
        if (inboundPassthrough) {
            ctx.fireChannelRead(input)
            return
        }
        try {
            if (switchedToFallback || !input.isReadable) return

            if (!authenticated) {
                if (initByteBuf == null) {
                    initByteBuf = ctx.alloc().buffer()
                }
                initByteBuf!!.writeBytes(input, input.readerIndex(), input.readableBytes())
            } else {
                initByteBuf?.release()
                initByteBuf = null
            }

            tlsConnection.feed(input.nioBuffer())
            while (!inboundPassthrough && !switchedToFallback) {
                val event = tlsConnection.nextEvent() ?: break
                handleClientEvent(ctx, event)
                if (event is TlsClientEvent.ClientError || event is TlsClientEvent.ClientAlert) break
            }
            if (inboundPassthrough) {
                ctx.fireChannelRead(tlsConnection.drainUndecryptedInbound().transferToByteBuf())
            }
        } finally {
            input.release()
        }
    }

    override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
        logger.error("exception caught", cause)
        if (authenticated) {
            if (cause is TlsUsageException) {
                closeAfterWrite(
                    ctx,
                    writeOutbound(ctx, listOf(cause.replyAlertRecord)),
                    "exception caught in tls handler",
                    cause
                )
            } else {
                close(ctx, "exception caught in tls handler", cause)
            }
        } else {
            switchToFallback(ctx, "exception caught in tls handler", cause)
        }
    }

    override fun channelInactive(ctx: ChannelHandlerContext) {
        tlsConnection.close(ctx.channel().attr(CLOSE_CAUSE_KEY).get())
        initByteBuf?.release()
        super.channelInactive(ctx)
    }

    override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
        if (!outboundPassthrough && msg is ByteBuf && tlsConnection.state == TlsState.Established) {
            try {
                val records = tlsConnection.execute(
                    TlsCommand.SendApplicationData(msg.nioBuffer())
                )
                super.write(ctx, records.transferToCompositeBuffer(ctx.alloc()), promise)
            } finally {
                msg.release()
            }
            return
        }
        super.write(ctx, msg, promise)
    }

    override fun close(ctx: ChannelHandlerContext, promise: ChannelPromise?) {
        if (!outboundPassthrough) {
            // we hold the outer tls connection, we should send close notify
            val records = tlsConnection.execute(TlsCommand.Close)
            writeOutbound(ctx, records)
                .addListener {
                    super.close(ctx, promise)
                }
        } else {
            // we not hold tls connection, just close
            super.close(ctx, promise)
        }
    }

    private fun handleClientEvent(ctx: ChannelHandlerContext, event: TlsClientEvent) {
        when (event) {
            is TlsClientEvent.ClientAlert -> {
                if (event.reply != null) {
                    closeAfterWrite(
                        ctx,
                        writeOutbound(ctx, listOf(event.reply!!)),
                        "received a close notify from client"
                    )
                } else {
                    close(ctx, "received a fatal alert or user cancelled from client")
                }
            }

            is TlsClientEvent.ClientHello -> {
                check(!authenticated) { "Received a second ClientHello" }
                event.use {
                    when (val auth = authenticator.doAuth(event.data, allocator)) {
                        is AuthResult.Failure -> switchToFallback(ctx, auth.reason.toString())
                        is AuthResult.Success -> {
                            authenticated = true
                            logger.info("received client hello, auth success")
                            ctx.channel().setOption(
                                ChannelOption.WRITE_BUFFER_WATER_MARK,
                                WriteBufferWaterMark(
                                    proxyBufferConfig.nettyWriteLowBufferMark,
                                    proxyBufferConfig.nettyWriteHighBufferMark
                                )
                            )
                            sendServerFlight(ctx, auth.authKey)
                        }
                    }
                }
            }

            TlsClientEvent.ClientFinished -> {
                logger.info("client finished, transition to established state")
            }

            is TlsClientEvent.ClientApplicationData -> {
                ctx.fireChannelRead(event.decryptedPayload.transferToByteBuf())
            }

            is TlsClientEvent.ClientKeyUpdate -> {
                event.reply?.let {
                    writeOutbound(ctx, listOf(it))
                }
            }

            is TlsClientEvent.ClientError -> {
                if (!authenticated) {
                    event.reply.close()
                    switchToFallback(
                        ctx,
                        "client tls error",
                        event.peerProtocolException
                    )
                } else {
                    closeAfterWrite(
                        ctx,
                        writeOutbound(ctx, listOf(event.reply)),
                        "client tls error",
                        event.peerProtocolException
                    )
                }
            }
        }
    }

    private fun writeOutbound(ctx: ChannelHandlerContext, records: List<TlsByteBuf>): ChannelFuture {
        if (outboundPassthrough) {
            records.forEach { it.close() }
            return ctx.newSucceededFuture()
        }
        return ctx.writeAndFlush(records.transferToCompositeBuffer(ctx.alloc()))
    }

    private fun close(ctx: ChannelHandlerContext, reason: String? = null, cause: Throwable? = null) {
        logger.info("manual close called with reason: $reason, current tls state ${tlsConnection.state}", cause)
        if (!ctx.channel().isActive) return
        ctx.channel().attr(CLOSE_CAUSE_KEY).set(cause)
        ctx.close()
    }

    private fun closeAfterWrite(
        ctx: ChannelHandlerContext,
        writeFuture: ChannelFuture,
        reason: String? = null,
        cause: Throwable? = null
    ) {
        writeFuture.addListener(ChannelFutureListener { close(ctx, reason, cause) })
    }

    private fun sendServerFlight(ctx: ChannelHandlerContext, authKey: ByteArray) {
        val reply = TlsCommand.SendServerFlight(
            EncryptedExtensionsData(),
            applyAuthKeySignature(authKey, allocator),
            handshakeRecordProfile.recordPayloadLengths,
            handshakeRecordProfile.serverHelloExtensionOrder,
        ).use { command ->
            tlsConnection.execute(command)
        }
        writeOutbound(ctx, reply)
    }

    private fun switchToFallback(ctx: ChannelHandlerContext, reason: String, cause: Throwable? = null) {
        if (switchedToFallback || authenticated || !ctx.channel().isActive) return
        switchedToFallback = true
        tlsConnection.close(cause)
        logger.warn("switching unauthenticated connection to fallback: $reason", cause)
        val fallbackHandler = fallbackHandlerFactory.newForwardHandler(initByteBuf)
        val currentHandlerName = ctx.name()
        ctx.pipeline().apply {
            remove(IdleStateHandler::class.java.simpleName)
            var foundCurrent = false
            val bizHandlerNames = names().filterNot { it.contains("TailContext") }
            for (name in bizHandlerNames) {
                if (foundCurrent) {
                    remove(name)
                }
                if (name == currentHandlerName) {
                    foundCurrent = true
                }
            }
            addAfter(ctx.name(), fallbackHandler::class.java.simpleName, fallbackHandler)
            remove(this@RealityTlsConnectionHandler)
        }
    }

}
