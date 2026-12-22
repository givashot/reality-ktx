package org.givashot.reality.relay

import io.netty.bootstrap.Bootstrap
import io.netty.channel.*
import io.netty.channel.socket.nio.NioSocketChannel

object UpstreamChannelConnector {

    fun connect(
        eventGroup: EventLoopGroup,
        handler: ChannelHandler,
        host: String,
        port: Int,
        connectTimeoutMillis: Int,
        lowWriteBufferWaterMark: Int,
        highWriteBufferWaterMark: Int,
    ): ChannelFuture {
        return Bootstrap()
            .group(eventGroup)
            .channel(NioSocketChannel::class.java)
            .option(
                ChannelOption.CONNECT_TIMEOUT_MILLIS,
                connectTimeoutMillis
            )
            .option(
                ChannelOption.WRITE_BUFFER_WATER_MARK,
                WriteBufferWaterMark(lowWriteBufferWaterMark, highWriteBufferWaterMark)
            )
            .handler(handler)
            .connect(host, port)
    }

}