package org.givashot.reality.fallback

import io.netty.buffer.ByteBuf
import io.netty.channel.*
import io.netty.channel.socket.SocketChannel
import io.netty.util.ReferenceCountUtil
import org.givashot.reality.RealityServer.Companion.CONNECTION_NUM_KEY
import org.givashot.reality.config.Buffer
import org.givashot.reality.config.FallbackDest
import org.givashot.reality.ext.shortenLogHost
import org.givashot.reality.handler.LoggerHandler
import org.givashot.reality.handler.LoggerHandler.STREAM_DIRECTION_KEY
import org.givashot.reality.handler.TrafficCountHandler
import org.givashot.reality.handler.VlessDuplexHandler.Companion.LOG_TARGET_KEY
import org.givashot.reality.relay.RelayUpstreamInboundHandler
import org.givashot.reality.relay.TcpRelaySession
import org.givashot.reality.relay.TcpRelaySessionFactory
import org.givashot.reality.relay.UpstreamChannelConnector
import org.slf4j.LoggerFactory

class FallbackDownstreamInboundHandler(
    fallbackDestConfig: FallbackDest,
    private val fallbackBufferConfig: Buffer.Config,
    private val relaySessionFactory: TcpRelaySessionFactory,
    private val connectTimeoutMillis: Int,
    private val initialBytes: ByteBuf?,
) : ChannelInboundHandlerAdapter() {

    private val upstreamHost: String = fallbackDestConfig.host
    private val upstreamPort: Int = fallbackDestConfig.port

    var tcpRelaySession: TcpRelaySession? = null
    var connectFuture: ChannelFuture? = null

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        val downstreamChannel = ctx.channel()
        downstreamChannel.setOption(
            ChannelOption.WRITE_BUFFER_WATER_MARK,
            WriteBufferWaterMark(
                fallbackBufferConfig.nettyWriteLowBufferMark,
                fallbackBufferConfig.nettyWriteHighBufferMark
            )
        )
        val logTarget = "${upstreamHost.shortenLogHost()}:$upstreamPort"
        val logTagPrefix = "#${downstreamChannel.attr(CONNECTION_NUM_KEY).get()}#$logTarget"
        val tcpRelaySession = relaySessionFactory.newRelaySession(logTagPrefix, downstreamChannel)
        this.tcpRelaySession = tcpRelaySession

        if (initialBytes != null) {
            tcpRelaySession.enqueueDownstreamBytes(initialBytes)
        }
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
                    upstreamChannel.pipeline().addLast(RelayUpstreamInboundHandler(tcpRelaySession))
                }
            },
            upstreamHost,
            upstreamPort,
            connectTimeoutMillis,
            fallbackBufferConfig.nettyWriteLowBufferMark,
            fallbackBufferConfig.nettyWriteHighBufferMark
        ).addListener { future ->
            if (!future.isSuccess) {
                tcpRelaySession.failed(
                    "could not connect to fallback",
                    future.cause(),
                )
            }
        }
    }

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        if (msg is ByteBuf && tcpRelaySession != null) {
            tcpRelaySession!!.enqueueDownstreamBytes(msg)
        } else {
            ReferenceCountUtil.release(msg)
        }
    }

    override fun channelWritabilityChanged(ctx: ChannelHandlerContext) {
        tcpRelaySession?.downstreamWritabilityChanged()
        super.channelWritabilityChanged(ctx)
    }

    override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
        if (tcpRelaySession != null) {
            tcpRelaySession!!.failed("exception caught in fallback downstream", cause)
        } else {
            logger.warn("exception caught in fallback downstream", cause)
            ctx.close()
        }
    }

    override fun channelInactive(ctx: ChannelHandlerContext) {
        connectFuture?.takeIf { it.isCancellable }?.cancel(false)
        tcpRelaySession?.downstreamClosed()
        ctx.fireChannelInactive()
    }

    companion object {
        private val logger = LoggerFactory.getLogger(FallbackDownstreamInboundHandler::class.java)
    }
}