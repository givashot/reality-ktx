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
import org.givashot.reality.relay.TcpRelaySession
import org.givashot.reality.relay.UpstreamChannelConnector
import org.givashot.reality.relay.UpstreamChannelHandler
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
    private val connectTimeoutMillis: Int = DEFAULT_CONNECT_TIMEOUT_MILLIS,
    private val maxPendingBytesPerDirection: Long = DEFAULT_MAX_PENDING_BYTES,
    private val flowPolicy: VlessFlowPolicy = VlessFlowPolicy(),
    private val visionPaddingPolicy: VisionPaddingPolicy = VisionPaddingPolicy.DEFAULT,
    private val tlsOuterBypass: TlsOuterEncryptionBypass
) : ChannelDuplexHandler() {

    companion object {
        private const val DEFAULT_CONNECT_TIMEOUT_MILLIS = 5000
        private const val DEFAULT_MAX_PENDING_BYTES = 1L shl 20

        val TARGET_KEY: AttributeKey<String> = AttributeKey.valueOf("TARGET_KEY")
    }

    private enum class Phase { WaitingHeader, Relaying, Closed }

    private lateinit var logger: Logger
    private var phase = Phase.WaitingHeader
    private var headerBuf: ByteBuf? = null
    private var vlessVersion: Byte? = null
    private var relaySession: TcpRelaySession? = null
    private var connectFuture: ChannelFuture? = null
    private var sendVlessResponseHeader = false
    private var frameCodec: VisionFrameCodec? = null
    private var directWriteSwitched = false
    private var directReadSwitched = false
    private lateinit var allocator: NettyTlsByteBufAllocator

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        logger = LoggerFactory.getLogger("VlessHandler#${ctx.channel().attr(CONNECTION_NUM_KEY).get()}")
        allocator = NettyTlsByteBufAllocator(ctx.alloc())
    }

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        if (msg !is ByteBuf) {
            ReferenceCountUtil.release(msg)
            return
        }
        when (phase) {
            Phase.WaitingHeader -> {
                onHeaderBytes(ctx, msg)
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
        logger.error("Exception caught called with cause.msg: ${cause.message}", cause)
        val relay = relaySession
        if (relay == null) {
            logger.warn("VLESS connection failed before relay started", cause)
            ctx.close()
        } else {
            relay.failed("VLESS relay failed", cause)
        }
    }

    override fun channelInactive(ctx: ChannelHandlerContext) {
        logger.info("channelInactive called")
        phase = Phase.Closed
        releaseHeaderBuffer()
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

    private fun onHeaderBytes(ctx: ChannelHandlerContext, msg: ByteBuf) {
        val headBuf = headerBuf ?: ctx.alloc().buffer().also { headerBuf = it }
        headBuf.writeBytes(msg)
        msg.release()

        val result = try {
            VlessRequestParser.parse(headBuf.nioBuffer())
        } catch (ex: Exception) {
            rejectHeader(ctx, "invalid VLESS request: ${ex.message}")
            return
        }

        when (result) {
            is VlessParseResult.NeedMoreData -> Unit

            is VlessParseResult.Complete -> {
                val vlessHeader = result.header
                val target = "${vlessHeader.host}:${vlessHeader.port}"
                ctx.channel().attr(TARGET_KEY).set(target)
                logger = LoggerFactory.getLogger("VlessHandler#${ctx.channel().attr(CONNECTION_NUM_KEY).get()}#$target")
                logger.info("vless parse received: $result")
                val rejection = flowPolicy.check(vlessHeader)
                if (rejection != null) {
                    rejectHeader(ctx, rejection)
                    return
                }
                vlessVersion = vlessHeader.version
                val initialPayload = headBuf.retainedSlice(
                    headBuf.readerIndex() + result.consumed,
                    headBuf.readableBytes() - result.consumed,
                )
                try {
                    startRelay(ctx, vlessHeader, initialPayload)
                } finally {
                    releaseHeaderBuffer()
                }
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

    private fun startRelay(ctx: ChannelHandlerContext, header: VlessRequestHeader, initialPayload: ByteBuf) {
        phase = Phase.Relaying
        val channel = ctx.channel()
        val relay = TcpRelaySession(channel, maxPendingBytesPerDirection, "${header.host}:${header.port}")
        relaySession = relay

        if (header.decodedAddons.isVision) {
            // allocate new uuid, headerBuf will release which owned uuid after start relay.
            // the new allocated uuid ownship will transfer to vision frame codec
            val uuid = allocator.allocate(header.uuid.remaining()).bufferApply {
                put(header.uuid)
                rewind()
            }
            frameCodec = VisionFrameCodec(uuid, allocator, visionPaddingPolicy)
        }

        // Do not read client data until the target is connected and able to accept writes.
        channel.config().isAutoRead = false
        enqueueClientBytes(relay, initialPayload)

        connectFuture = UpstreamChannelConnector.connect(
            channel.eventLoop(),
            object : ChannelInitializer<SocketChannel>() {
                override fun initChannel(peerChannel: SocketChannel) {
                    peerChannel.config().isAutoRead = false
                    peerChannel.pipeline().addLast(UpstreamChannelHandler(relay))
                }
            },
            header.host,
            header.port,
            connectTimeoutMillis,
        ).addListener { future ->
            if (!future.isSuccess) {
                relay.failed("could not connect to VLESS target", future.cause())
            }
        }
    }

    private fun rejectHeader(ctx: ChannelHandlerContext, reason: String) {
        logger.warn("Closing VLESS connection: $reason")
        phase = Phase.Closed
        releaseHeaderBuffer()
        ctx.close()
    }

    private fun releaseHeaderBuffer() {
        headerBuf?.release()
        headerBuf = null
    }
}
