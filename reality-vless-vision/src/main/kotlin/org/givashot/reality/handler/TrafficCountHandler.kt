package org.givashot.reality.handler

import io.netty.buffer.ByteBuf
import io.netty.buffer.ByteBufHolder
import io.netty.channel.ChannelDuplexHandler
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelPromise
import io.netty.channel.FileRegion
import io.netty.util.AttributeKey

class TrafficCountHandler: ChannelDuplexHandler() {

    companion object {
        val INBOUND_BYTES_KEY: AttributeKey<Long> = AttributeKey.valueOf("INBOUND_BYTES_KEY")
        val OUTBOUND_BYTES_KEY: AttributeKey<Long> = AttributeKey.valueOf("OUTBOUND_BYTES_KEY")
    }

    private var inboundBytes: Long = 0
    private var outboundBytes: Long = 0

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        inboundBytes += calculateSize(msg)
        ctx.channel().attr(INBOUND_BYTES_KEY).set(inboundBytes)
        super.channelRead(ctx, msg)
    }

    override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
        outboundBytes += calculateSize(msg)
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