package org.givashot.reality.handler

import io.netty.buffer.ByteBuf
import io.netty.channel.*
import io.netty.channel.socket.SocketChannel
import io.netty.handler.timeout.IdleStateEvent
import io.netty.util.AttributeKey
import io.netty.util.ReferenceCountUtil
import org.givashot.reality.CONNECTION_NUM_KEY
import org.givashot.reality.buffer.NettyTlsByteBufAllocator
import org.givashot.reality.buffer.transferToByteBuf
import org.givashot.reality.config.Buffer
import org.givashot.reality.ext.shortenLogHost
import org.givashot.reality.relay.RelayUpstreamInboundHandler
import org.givashot.reality.relay.TcpRelaySession
import org.givashot.reality.relay.TcpRelaySessionFactory
import org.givashot.reality.relay.UpstreamChannelConnector
import org.givashot.tunnel.vless.*
import org.givashot.tunnel.vless.vision.VisionFrameCodec
import org.givashot.tunnel.vless.vision.VisionPaddingPolicy
import org.slf4j.Logger
import org.slf4j.LoggerFactory

/**
 * Handles the VLESS request on an authenticated TLS connection and relays it to the requested TCP target.
 * Sits after [RealityTlsConnectionHandler] in the pipeline: inbound, it receives decrypted client data; outbound,
 * it sees everything written towards the client.
 *
 * For the `xtls-rprx-vision` flow the client data is unpadded on the way to the target and the target data is padded
 * on the way to the client. Once either side's Vision stream ends with a direct-copy command, the outer TLS layer
 * is bypassed through [TlsOuterEncryptionBypass], which therefore must be provided by a handler earlier in the pipeline.
 */
class VlessDuplexHandler(
    private val tlsOuterBypass: TlsOuterEncryptionBypass,
    private val relaySessionFactory: TcpRelaySessionFactory,
    private val proxyBufferConfig: Buffer.Config,
    private val connectTimeoutMillis: Int = DEFAULT_CONNECT_TIMEOUT_MILLIS,
    private val flowPolicy: VlessFlowPolicy = VlessFlowPolicy(),
    private val visionPaddingPolicy: VisionPaddingPolicy = VisionPaddingPolicy()
) : ChannelDuplexHandler() {

    companion object {
        private const val DEFAULT_CONNECT_TIMEOUT_MILLIS = 5000

        val LOG_TARGET_KEY: AttributeKey<String> = AttributeKey.valueOf("LOG_TARGET_KEY")
    }

    private enum class Phase { WaitingHeader, Relaying, Closed }

    private lateinit var logger: Logger
    private var phase = Phase.WaitingHeader
    private var vlessHeaderBuf: ByteBuf? = null
    private var vlessVersion: Byte? = null
    private var relaySession: TcpRelaySession? = null
    private var connectFuture: ChannelFuture? = null
    private var sendVlessResponseHeader = false
    private var frameCodec: VisionFrameCodec? = null
    private var directWriteSwitched = false
    private var directReadSwitched = false
    private lateinit var allocator: NettyTlsByteBufAllocator

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        logger = LoggerFactory.getLogger("#${ctx.channel().attr(CONNECTION_NUM_KEY).get()}#VlessHandler")
        allocator = NettyTlsByteBufAllocator(ctx.alloc())
    }

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        if (msg !is ByteBuf) {
            ReferenceCountUtil.release(msg)
            return
        }
        when (phase) {
            Phase.WaitingHeader -> {
                parseVlessHeader(ctx, msg)
            }

            Phase.Relaying -> {
                val relay = relaySession
                if (relay == null) msg.release() else enqueueClientBytes(relay, msg)
            }

            Phase.Closed -> msg.release()
        }
    }

    override fun channelWritabilityChanged(ctx: ChannelHandlerContext) {
        relaySession?.downstreamWritabilityChanged()
        super.channelWritabilityChanged(ctx)
    }

    override fun userEventTriggered(ctx: ChannelHandlerContext, evt: Any) {
        logger.info("user event triggered called with evt: $evt")
        if (evt is IdleStateEvent) {
            val relay = relaySession
            if (relay == null) ctx.close() else relay.failed("idle timeout")
        } else {
            super.userEventTriggered(ctx, evt)
        }
    }

    override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
        logger.error("exception caught called with msg: ${cause.message}", cause)
        val relay = relaySession
        if (relay == null) {
            logger.warn("vless connection failed before relay started", cause)
            ctx.close()
        } else {
            relay.failed("exception caught in vless handler", cause)
        }
    }

    override fun channelInactive(ctx: ChannelHandlerContext) {
        phase = Phase.Closed
        releaseVlessHeaderBuf()
        connectFuture?.takeIf { it.isCancellable }?.cancel(false)
        relaySession?.downstreamClosed()
        frameCodec?.serverRelease()
        super.channelInactive(ctx)
    }

    /** Pads the data of the target for a Vision client; everything else is written as it is. */
    override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
        val frameCodec = this@VlessDuplexHandler.frameCodec
        if (msg !is ByteBuf
            || phase != Phase.Relaying
            || frameCodec == null
            || !frameCodec.serverEncoder.encoding
        ) {
            super.write(ctx, msg, promise)
            return
        }

        try {
            val visionFrame = frameCodec.serverEncode(msg.nioBuffer()).transferToByteBuf()
            val version = vlessVersion
            val output = if (!sendVlessResponseHeader && version != null) {
                ctx.alloc().compositeBuffer(2).apply {
                    addComponent(true, VlessResponseHeader.encode(version, allocator).transferToByteBuf())
                    addComponent(true, visionFrame)
                }
            } else {
                visionFrame
            }
            super.write(ctx, output, promise)
            if (!sendVlessResponseHeader && vlessVersion != null) sendVlessResponseHeader = true
            // The frames above were encrypted synchronously, so what follows may leave the outer TLS layer.
            if (!directWriteSwitched
                && !frameCodec.serverEncoder.encoding
                && frameCodec.serverEncoder.supportDirectRelay == true
            ) {
                directWriteSwitched = true
                tlsOuterBypass.stopEncrypting()
            }
        } finally {
            msg.release()
        }
    }

    private fun parseVlessHeader(ctx: ChannelHandlerContext, msg: ByteBuf) {
        val headBuf = vlessHeaderBuf ?: ctx.alloc().buffer().also { vlessHeaderBuf = it }
        headBuf.writeBytes(msg)
        msg.release()

        val result = try {
            VlessRequestParser.parse(headBuf.nioBuffer())
        } catch (ex: Exception) {
            rejectVlessHeader(ctx, ex.message.toString())
            return
        }

        when (result) {
            is VlessParseResult.NeedMoreData -> Unit

            is VlessParseResult.Complete -> {
                val vlessHeader = result.header
                val logTarget = "${vlessHeader.host.shortenLogHost()}:${vlessHeader.port}"
                ctx.channel().attr(LOG_TARGET_KEY).set(logTarget)
                val logTagPrefix = "#${ctx.channel().attr(CONNECTION_NUM_KEY).get()}#$logTarget"
                logger = LoggerFactory.getLogger("${logTagPrefix}#VlessHandler")
                logger.info("vless header parsed: $result")
                val rejection = flowPolicy.check(vlessHeader)
                if (rejection != null) {
                    rejectVlessHeader(ctx, rejection)
                    return
                }
                vlessVersion = vlessHeader.version
                val initialPayload = headBuf.retainedSlice(
                    headBuf.readerIndex() + result.consumed,
                    headBuf.readableBytes() - result.consumed,
                )
                try {
                    startRelay(logTagPrefix, ctx, vlessHeader, initialPayload)
                } finally {
                    releaseVlessHeaderBuf()
                }
            }
        }
    }

    private fun rejectVlessHeader(ctx: ChannelHandlerContext, reason: String) {
        logger.warn("reject vless head by: $reason")
        phase = Phase.Closed
        releaseVlessHeaderBuf()
        ctx.close()
    }

    private fun startRelay(
        logTagPrefix: String,
        ctx: ChannelHandlerContext,
        header: VlessRequestHeader,
        initialPayload: ByteBuf
    ) {
        phase = Phase.Relaying
        val downstreamChannel = ctx.channel()
        val relaySession = relaySessionFactory.newRelaySession(logTagPrefix, downstreamChannel)
        this.relaySession = relaySession

        if (header.decodedAddons.isVision) {
            // allocate new uuid, headerBuf will release which owned uuid after start relay.
            // the new allocated uuid ownship will transfer to vision frame codec
            val uuid = allocator.allocate(header.uuid.remaining()).bufferApply {
                put(header.uuid)
                rewind()
            }
            frameCodec = VisionFrameCodec(logTagPrefix, uuid, allocator, visionPaddingPolicy)
        }
        enqueueClientBytes(relaySession, initialPayload)
        connectFuture = UpstreamChannelConnector.connect(
            downstreamChannel.eventLoop(),
            object : ChannelInitializer<SocketChannel>() {
                override fun initChannel(upstreamChannel: SocketChannel) {
                    if (!downstreamChannel.isActive) {
                        upstreamChannel.close()
                        return
                    }
                    upstreamChannel.attr(CONNECTION_NUM_KEY).set(downstreamChannel.attr(CONNECTION_NUM_KEY).get())
                    upstreamChannel.attr(LOG_TARGET_KEY).set(downstreamChannel.attr(LOG_TARGET_KEY).get())
                    upstreamChannel.pipeline().addLast(LoggerHandler("up"))
                    upstreamChannel.pipeline().addLast(RelayUpstreamInboundHandler(relaySession))
                }
            },
            header.host,
            header.port,
            connectTimeoutMillis,
            proxyBufferConfig.nettyWriteLowBufferMark,
            proxyBufferConfig.nettyWriteHighBufferMark
        ).addListener { future ->
            if (!future.isSuccess) {
                relaySession.failed("could not connect to target", future.cause())
            }
        }
    }

    /**
     * Forwards client data to the target. For Vision the frames are unpadded first, and a direct-copy command makes
     * the outer TLS layer pass up the rest of the client's stream as it is.
     */
    private fun enqueueClientBytes(relay: TcpRelaySession, bytes: ByteBuf) {
        val frameCodec = frameCodec
        if (frameCodec == null || !frameCodec.decoder.decoding) {
            relay.enqueueDownstreamBytes(bytes)
            return
        }
        try {
            val content = frameCodec.decode(bytes.nioBuffer())
            relay.enqueueDownstreamBytes(content.transferToByteBuf())
            if (!directReadSwitched && frameCodec.decoder.directRelay) {
                directReadSwitched = true
                tlsOuterBypass.stopDecrypting()
            }
        } finally {
            bytes.release()
        }
    }

    private fun releaseVlessHeaderBuf() {
        vlessHeaderBuf?.release()
        vlessHeaderBuf = null
    }
}
