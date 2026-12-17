package org.givashot.reality.handler

import io.netty.buffer.ByteBuf
import io.netty.buffer.ByteBufUtil
import io.netty.channel.*
import io.netty.handler.timeout.IdleStateHandler
import io.netty.util.AttributeKey
import org.givashot.reality.CONNECTION_NUM_KEY
import org.givashot.reality.authentication.AuthResult
import org.givashot.reality.authentication.Authenticator
import org.givashot.reality.buffer.NettyTlsByteBufAllocator
import org.givashot.reality.buffer.transferToByteBuf
import org.givashot.reality.buffer.transferToCompositeBuffer
import org.givashot.reality.crypto.applyAuthKeySignature
import org.givashot.reality.fallback.FallbackHandlerFactory
import org.givashot.reality.fallback.HandshakeRecordProfile
import org.givashot.reality.handler.VlessDuplexHandler.Companion.TARGET_KEY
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
    private var readingTls = false

    private var connLogger: Logger? = null
    private var connTargetLogger: Logger? = null

    private val logger: Logger
        get() {
            return if (connTargetLogger != null) {
                connTargetLogger!!
            } else {
                if (context!!.channel().hasAttr(TARGET_KEY)) {
                    connLogger = null
                    connTargetLogger = LoggerFactory.getLogger(
                        "TlsHandler" +
                                "#${context!!.channel().attr(CONNECTION_NUM_KEY).get()}" +
                                "#${context!!.channel().attr(TARGET_KEY).get()}"
                    )
                    connTargetLogger!!
                } else {
                    if (connLogger == null) {
                        connLogger =
                            LoggerFactory.getLogger("TlsHandler#${context!!.channel().attr(CONNECTION_NUM_KEY).get()}")
                    }
                    connLogger!!
                }
            }
        }

    override fun stopDecrypting() {
        logger.info("Stop decrypting called")
        if (inboundPassthrough) return
        inboundPassthrough = true
        // While records are being read, the read loop hands over the undecrypted rest once it unwinds.
        if (!readingTls) forwardUndecryptedInbound(checkNotNull(context))
    }

    override fun stopEncrypting() {
        logger.info("Stop encrypting called")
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
            readingTls = true
            try {
                while (!inboundPassthrough && !switchedToFallback) {
                    val event = tlsConnection.nextEvent() ?: break
                    handleClientEvent(ctx, event)
                    if (event is TlsClientEvent.ClientError || event is TlsClientEvent.ClientAlert) break
                }
            } finally {
                readingTls = false
            }
            if (inboundPassthrough) forwardUndecryptedInbound(ctx)
        } finally {
            input.release()
        }
    }

    override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
        if (!outboundPassthrough && msg is ByteBuf && tlsConnection.state == TlsState.Established) {
            try {
                val dumpMsg = {
                    val maxDumpSize = if (logger.isDebugEnabled) Int.MAX_VALUE else 100
                    "write outbound application bytes, size = ${msg.readableBytes()}, dump_content = ${
                        ByteBufUtil.hexDump(
                            msg,
                            msg.readerIndex(),
                            msg.readableBytes().coerceAtMost(maxDumpSize)
                        )
                    }"
                }
                if (logger.isDebugEnabled) {
                    logger.debug(dumpMsg.invoke())
                } else {
                    logger.atInfo().log(dumpMsg)
                }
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

    override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
        logger.error("exception caught", cause)
        if (authenticated) {
            if (cause is TlsUsageException) {
                closeAfterWrite(
                    ctx,
                    writeOutbound(ctx, listOf(cause.replyAlertRecord)),
                    cause.message,
                    cause
                )
            } else {
                close(ctx, "TLS connection handler failed", cause)
            }
        } else {
            switchToFallback(ctx, "TLS connection handler failed", cause)
        }
    }

    override fun close(ctx: ChannelHandlerContext, promise: ChannelPromise?) {
        logger.info("close called, outboundPassthrough = $outboundPassthrough")
        // the proxy dest closed the connection or idle timeout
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

    override fun channelInactive(ctx: ChannelHandlerContext) {
        logger.info("channelInactive called")
        tlsConnection.close(ctx.channel().attr(CLOSE_CAUSE_KEY).get())
        initByteBuf?.release()
        super.channelInactive(ctx)
    }

    private fun writeOutbound(ctx: ChannelHandlerContext, records: List<TlsByteBuf>): ChannelFuture {
        if (outboundPassthrough) {
            records.forEach { it.close() }
            return ctx.newSucceededFuture()
        }
        return ctx.writeAndFlush(records.transferToCompositeBuffer(ctx.alloc()))
    }

    private fun close(ctx: ChannelHandlerContext, reason: String? = null, cause: Throwable? = null) {
        logger.info("manual close called with reason = $reason in TLS state ${tlsConnection.state}", cause)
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

    private fun handleClientEvent(ctx: ChannelHandlerContext, event: TlsClientEvent) {
        logger.info("handleClientEvent called with event: ${event::class.simpleName}")
        when (event) {
            is TlsClientEvent.ClientAlert -> {
                if (event.reply != null) {
                    closeAfterWrite(
                        ctx,
                        writeOutbound(ctx, listOf(event.reply!!)),
                        "received a close notify"
                    )
                } else {
                    close(ctx, "received a fatal alert or user cancelled")
                }
            }

            is TlsClientEvent.ClientHello -> {
                check(!authenticated) { "Received a second ClientHello" }
                event.use {
                    when (val auth = authenticator.doAuth(event.data, allocator)) {
                        is AuthResult.Failure -> switchToFallback(ctx, auth.reason.toString())
                        is AuthResult.Success -> {
                            authenticated = true
                            sendServerFlight(ctx, auth.authKey)
                        }
                    }
                }
            }

            TlsClientEvent.ClientFinished -> Unit

            is TlsClientEvent.ClientApplicationData -> {
                val dataBuf = event.decryptedPayload.transferToByteBuf()
                val dumpMsg = {
                    val maxDumpSize = if (logger.isDebugEnabled) Int.MAX_VALUE else 100
                    "received inbound application bytes, size = ${dataBuf.readableBytes()}, dump_content = ${
                        ByteBufUtil.hexDump(
                            dataBuf,
                            dataBuf.readerIndex(),
                            dataBuf.readableBytes().coerceAtMost(maxDumpSize)
                        )
                    }"
                }
                if (logger.isDebugEnabled) {
                    logger.debug(dumpMsg.invoke())
                } else {
                    logger.atInfo().log(dumpMsg)
                }
                ctx.fireChannelRead(dataBuf)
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
                        event.peerProtocolException.message.toString(),
                        event.peerProtocolException
                    )
                } else {
                    closeAfterWrite(
                        ctx,
                        writeOutbound(ctx, listOf(event.reply)),
                        event.peerProtocolException.message,
                        event.peerProtocolException
                    )
                }
            }
        }
    }

    private fun sendServerFlight(ctx: ChannelHandlerContext, authKey: ByteArray) {
        logger.info("sendServerFlight called")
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
        if (switchedToFallback || authenticated) return
        switchedToFallback = true
        tlsConnection.close(cause)
        logger.warn("Switching unauthenticated connection to fallback: $reason", cause)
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

    private fun forwardUndecryptedInbound(ctx: ChannelHandlerContext) {
        val restByteBuf = tlsConnection.drainUndecryptedInbound().transferToByteBuf()
        val dumpMsg = {
            val maxDumpSize = if (logger.isDebugEnabled) Int.MAX_VALUE else 100
            "forwardUndecryptedInbound called, rest.size = ${restByteBuf.readableBytes()}, dump_content = ${
                ByteBufUtil.hexDump(
                    restByteBuf,
                    restByteBuf.readerIndex(),
                    restByteBuf.readableBytes().coerceAtMost(maxDumpSize)
                )
            }"
        }
        if (logger.isDebugEnabled) {
            logger.debug(dumpMsg.invoke())
        } else {
            logger.atInfo().log(dumpMsg)
        }
        ctx.fireChannelRead(restByteBuf)
    }

}
