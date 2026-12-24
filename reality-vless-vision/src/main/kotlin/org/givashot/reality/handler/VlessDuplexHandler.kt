package org.givashot.reality.handler

import io.netty.buffer.ByteBuf
import io.netty.channel.*
import io.netty.channel.socket.SocketChannel
import io.netty.handler.timeout.IdleStateEvent
import io.netty.handler.traffic.ChannelTrafficShapingHandler
import io.netty.util.AttributeKey
import org.givashot.reality.RealityServer.Companion.CONNECTION_NUM_KEY
import org.givashot.reality.buffer.NettyTlsByteBufAllocator
import org.givashot.reality.buffer.transferToByteBuf
import org.givashot.reality.config.Buffer
import org.givashot.reality.ext.shortenLogHost
import org.givashot.reality.handler.LoggerHandler.STREAM_DIRECTION_KEY
import org.givashot.reality.handler.TrafficCountHandler.INBOUND_BYTES_KEY
import org.givashot.reality.handler.TrafficCountHandler.OUTBOUND_BYTES_KEY
import org.givashot.reality.relay.RelayUpstreamInboundHandler
import org.givashot.reality.relay.TcpRelaySession
import org.givashot.reality.relay.TcpRelaySessionFactory
import org.givashot.reality.relay.UpstreamChannelConnector
import org.givashot.reality.service.*
import org.givashot.tunnel.vless.VlessParseResult
import org.givashot.tunnel.vless.VlessRequestHeader
import org.givashot.tunnel.vless.VlessRequestParser
import org.givashot.tunnel.vless.VlessResponseHeader
import org.givashot.tunnel.vless.const.VLESS_COMMAND_TYPE_TCP
import org.givashot.tunnel.vless.const.VLESS_FLOW_XTLS_RPRX_VISION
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
    private val userPanelService: UserPanelService<String>,
    private val connectTimeoutMillis: Int = DEFAULT_CONNECT_TIMEOUT_MILLIS,
    private val visionPaddingPolicy: VisionPaddingPolicy = VisionPaddingPolicy()
) : ChannelDuplexHandler() {

    companion object {
        val LOG_TARGET_KEY: AttributeKey<String> = AttributeKey.valueOf("LOG_TARGET_KEY")
        private const val DEFAULT_CONNECT_TIMEOUT_MILLIS = 5000
    }

    private lateinit var logger: Logger
    private lateinit var allocator: NettyTlsByteBufAllocator
    private lateinit var relaySession: TcpRelaySession
    private lateinit var connectFuture: ChannelFuture
    private lateinit var frameCodec: VisionFrameCodec
    private var vlessHeaderBuf: ByteBuf? = null
    private var vlessVersion: Byte = 0
    private var uuidStr = ""
    private var targetHost = ""
    private var sendVlessResponseHeader = false
    private var directWriteSwitched = false
    private var directReadSwitched = false
    private var targetConnected = false

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        logger = LoggerFactory.getLogger("#${ctx.channel().attr(CONNECTION_NUM_KEY).get()}#VlessHandler")
        allocator = NettyTlsByteBufAllocator(ctx.alloc())
    }

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        if (msg !is ByteBuf) {
            super.channelRead(ctx, msg)
            return
        }
        if (!::relaySession.isInitialized) {
            parseVlessHeader(ctx, msg)
        } else {
            enqueueClientBytes(msg)
        }
    }

    override fun channelWritabilityChanged(ctx: ChannelHandlerContext) {
        if (::relaySession.isInitialized) {
            relaySession.downstreamWritabilityChanged()
        }
        super.channelWritabilityChanged(ctx)
    }

    override fun userEventTriggered(ctx: ChannelHandlerContext, evt: Any) {
        logger.info("user event triggered called with evt: $evt")
        if (evt is IdleStateEvent) {
            if (::relaySession.isInitialized) {
                relaySession.failed("idle timeout")
            } else {
                ctx.close()
            }
        } else {
            super.userEventTriggered(ctx, evt)
        }
    }

    override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
        val relay = relaySession
        if (::relaySession.isInitialized) {
            relay.failed("exception caught in vless handler", cause)
        } else {
            logger.error("exception caught", cause)
            ctx.close()
        }
    }

    override fun channelInactive(ctx: ChannelHandlerContext) {
        releaseVlessHeaderBuf()
        if (::relaySession.isInitialized) {
            relaySession.downstreamClosed()
            frameCodec.serverRelease()
            connectFuture.takeIf { it.isCancellable }?.cancel(false)
            if (targetConnected) {
                val connNum = ctx.channel().attr(CONNECTION_NUM_KEY).get()
                val inboundBytes = ctx.channel().attr(INBOUND_BYTES_KEY).get() - relaySession.downstreamCachedInboundByteSize
                val outboundBytes = ctx.channel().attr(OUTBOUND_BYTES_KEY).get()
                userPanelService.asyncDataTrafficEvent {
                    put(TRAFFIC_EVENT_KEY_CONN_NUM, connNum)
                    put(TRAFFIC_EVENT_KEY_UUID, uuidStr)
                    put(TRAFFIC_EVENT_KEY_TARGET, targetHost)
                    put(TRAFFIC_EVENT_KEY_INBOUND_BYTES, inboundBytes)
                    put(TRAFFIC_EVENT_KEY_OUTBOUND_BYTES, outboundBytes)
                }
            }
        }
        super.channelInactive(ctx)
    }

    /** Pads the data of the target for a Vision client; everything else is written as it is. */
    override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
        if (msg !is ByteBuf || !frameCodec.serverEncoder.encoding) {
            super.write(ctx, msg, promise)
            return
        }

        try {
            val visionFrame = frameCodec.serverEncode(msg.nioBuffer()).transferToByteBuf()
            val output = if (!sendVlessResponseHeader) {
                sendVlessResponseHeader = true
                ctx.alloc().compositeBuffer(2).apply {
                    addComponent(true, VlessResponseHeader.encode(vlessVersion, allocator).transferToByteBuf())
                    addComponent(true, visionFrame)
                }
            } else {
                visionFrame
            }
            super.write(ctx, output, promise)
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
                vlessVersion = vlessHeader.version
                uuidStr = vlessHeader.uuidStr
                targetHost = vlessHeader.host
                val logTarget = "${vlessHeader.host.shortenLogHost()}:${vlessHeader.port}"
                ctx.channel().attr(LOG_TARGET_KEY).set(logTarget)
                val logTagPrefix = "#${ctx.channel().attr(CONNECTION_NUM_KEY).get()}#$logTarget"
                logger = LoggerFactory.getLogger("${logTagPrefix}#VlessHandler")
                logger.info("vless header parsed: $result")
                val proxyPolicy = userPanelService.resolveProxyPolicy(uuidStr)
                val rejection = checkVlessHeader(vlessHeader, proxyPolicy)
                if (rejection != null) {
                    rejectVlessHeader(ctx, rejection)
                    return
                }
                val initialPayload = headBuf.retainedSlice(
                    headBuf.readerIndex() + result.consumed,
                    headBuf.readableBytes() - result.consumed,
                )
                try {
                    startRelay(logTagPrefix, ctx, vlessHeader, initialPayload, proxyPolicy)
                } finally {
                    releaseVlessHeaderBuf()
                }
            }
        }
    }

    /**
     * @return the reason the request must be rejected, or null when it is acceptable.
     */
    fun checkVlessHeader(header: VlessRequestHeader, proxyPolicy: ProxyPolicy): String? {
        val flow = header.flow
        val command = header.command
        return when {
            command != VLESS_COMMAND_TYPE_TCP -> "unsupported VLESS command ${header.command}"
            header.port == 0 -> "VLESS target port must not be 0"
            header.host.isEmpty() -> "VLESS target host must not be empty"
            flow != VLESS_FLOW_XTLS_RPRX_VISION -> "VLESS flow '$flow' is not allowed"
            proxyPolicy is ProxyPolicy.Blocked -> "uuid not acceptable"
            else -> null
        }
    }

    private fun rejectVlessHeader(ctx: ChannelHandlerContext, reason: String) {
        logger.warn("reject vless head by: $reason")
        releaseVlessHeaderBuf()
        ctx.close()
    }

    private fun startRelay(
        logTagPrefix: String,
        ctx: ChannelHandlerContext,
        header: VlessRequestHeader,
        initialPayload: ByteBuf,
        proxyPolicy: ProxyPolicy
    ) {
        check(header.decodedAddons.isVision)
        val downstreamChannel = ctx.channel()
        relaySession = relaySessionFactory.newRelaySession(logTagPrefix, downstreamChannel)
        // allocate new uuid, headerBuf will release which owned uuid after start relay.
        // the new allocated uuid ownship will transfer to vision frame codec
        val uuid = allocator.allocate(header.uuid.remaining()).bufferApply {
            put(header.uuid)
            rewind()
        }
        frameCodec = VisionFrameCodec(logTagPrefix, uuid, allocator, visionPaddingPolicy)
        enqueueClientBytes(initialPayload)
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
                    upstreamChannel.attr(STREAM_DIRECTION_KEY).set("up")
                    upstreamChannel.pipeline().addLast(TrafficCountHandler)
                    upstreamChannel.pipeline().addLast(LoggerHandler)
                    upstreamChannel.pipeline().addLast(RelayUpstreamInboundHandler(relaySession))
                    proxyPolicy.workToChanelIfLimited(upstreamChannel)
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
            } else {
                targetConnected = true
            }
        }
        proxyPolicy.workToChanelIfLimited(downstreamChannel)
    }

    /**
     * Forwards client data to the target. For Vision the frames are unpadded first, and a direct-copy command makes
     * the outer TLS layer pass up the rest of the client's stream as it is.
     */
    private fun enqueueClientBytes(bytes: ByteBuf) {
        if (!frameCodec.decoder.decoding) {
            relaySession.enqueueDownstreamBytes(bytes)
            return
        }
        try {
            val content = frameCodec.decode(bytes.nioBuffer())
            relaySession.enqueueDownstreamBytes(content.transferToByteBuf())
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

    private fun ProxyPolicy.workToChanelIfLimited(channel: Channel) {
        if (this is ProxyPolicy.Limited) {
            channel.pipeline().addFirst(ChannelTrafficShapingHandler(outboundLimit, inboundLimit))
        }
    }
}
