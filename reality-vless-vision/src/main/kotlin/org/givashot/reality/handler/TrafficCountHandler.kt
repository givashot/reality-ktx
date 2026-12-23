package org.givashot.reality.handler

import io.netty.buffer.ByteBuf
import io.netty.buffer.ByteBufHolder
import io.netty.channel.*
import io.netty.util.AttributeKey

@ChannelHandler.Sharable
object TrafficCountHandler : ChannelDuplexHandler() {

    val INBOUND_BYTES_KEY: AttributeKey<Long> = AttributeKey.valueOf("INBOUND_BYTES_KEY")
    val OUTBOUND_BYTES_KEY: AttributeKey<Long> = AttributeKey.valueOf("OUTBOUND_BYTES_KEY")

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        ctx.channel().attr(INBOUND_BYTES_KEY).set(0)
        ctx.channel().attr(OUTBOUND_BYTES_KEY).set(0)
    }

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        val inboundBytes = (ctx.channel().attr(INBOUND_BYTES_KEY).get() ?: 0) + calculateSize(msg)
        ctx.channel().attr(INBOUND_BYTES_KEY).set(inboundBytes)
        super.channelRead(ctx, msg)
    }

    override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
        val outboundBytes = (ctx.channel().attr(OUTBOUND_BYTES_KEY).get() ?: 0) + calculateSize(msg)
        ctx.channel().attr(OUTBOUND_BYTES_KEY).set(outboundBytes)
        super.write(ctx, msg, promise)
    }

    private fun calculateSize(msg: Any?): Long {
        if (msg is ByteBuf) {
            return msg.readableBytes().toLong()
        }
        if (msg is ByteBufHolder) {
            return msg.content().readableBytes().toLong()
        }
        if (msg is FileRegion) {
            return msg.count()
        }
        return 0
    }

}