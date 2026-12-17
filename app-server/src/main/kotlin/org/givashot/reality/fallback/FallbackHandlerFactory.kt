package org.givashot.reality.fallback

import io.netty.buffer.ByteBuf
import io.netty.channel.ChannelHandler
import org.givashot.reality.config.Buffer
import org.givashot.reality.config.FallbackDest
import org.givashot.reality.relay.TcpRelaySessionFactory

class FallbackHandlerFactory(
    private val fallbackDest: FallbackDest,
    private val fallbackBufferConfig: Buffer.Config,
    private val connectTimeoutMillis: Int = 5_000
) {

    private val relaySessionFactory = TcpRelaySessionFactory(fallbackBufferConfig)

    fun newForwardHandler(initialBytes: ByteBuf? = null): ChannelHandler =
        FallbackDownstreamInboundHandler(
            fallbackDest,
            fallbackBufferConfig,
            relaySessionFactory,
            connectTimeoutMillis,
            initialBytes
        )

}


