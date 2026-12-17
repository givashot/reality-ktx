package org.givashot.reality.relay

import io.netty.buffer.ByteBuf
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelInboundHandlerAdapter
import io.netty.util.ReferenceCountUtil

class RelayUpstreamInboundHandler(private val tcpRelaySession: TcpRelaySession) : ChannelInboundHandlerAdapter() {

    override fun channelActive(ctx: ChannelHandlerContext) {
        tcpRelaySession.upstreamConnected(ctx.channel())
        super.channelActive(ctx)
    }

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        if (msg is ByteBuf) tcpRelaySession.enqueueUpstreamBytes(msg)
        else ReferenceCountUtil.release(msg)
    }

    override fun channelWritabilityChanged(ctx: ChannelHandlerContext) {
        tcpRelaySession.upstreamWritabilityChanged()
        super.channelWritabilityChanged(ctx)
    }

    override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
        tcpRelaySession.failed("exception caught in upstream inbond handler", cause)
        ctx.close()
    }

    override fun channelInactive(ctx: ChannelHandlerContext) {
        tcpRelaySession.upstreamClosed()
    }
}