package org.givashot.reality

import io.netty.bootstrap.ServerBootstrap
import io.netty.channel.Channel
import io.netty.channel.ChannelInitializer
import io.netty.channel.MultiThreadIoEventLoopGroup
import io.netty.channel.nio.NioIoHandler
import io.netty.channel.socket.SocketChannel
import io.netty.channel.socket.nio.NioServerSocketChannel
import io.netty.handler.timeout.IdleStateHandler
import io.netty.util.AttributeKey
import org.givashot.reality.authentication.Authenticator
import org.givashot.reality.config.RealityServerConfig
import org.givashot.reality.fallback.FallbackHandlerFactory
import org.givashot.reality.fallback.FallbackHandshakeRecordModel
import org.givashot.reality.handler.LoggerHandler
import org.givashot.reality.handler.LoggerHandler.STREAM_DIRECTION_KEY
import org.givashot.reality.handler.RealityTlsConnectionHandler
import org.givashot.reality.handler.TrafficCountHandler
import org.givashot.reality.handler.VlessDuplexHandler
import org.givashot.reality.relay.TcpRelaySessionFactory
import org.givashot.reality.service.UserPanelService
import org.slf4j.LoggerFactory
import java.util.concurrent.atomic.AtomicLong

class RealityServer(
    private val config: RealityServerConfig,
    private val userPanelService: UserPanelService<String>
) {

    private val logger = LoggerFactory.getLogger(RealityServer::class.java)

    companion object {
        val CONNECTION_NUM_KEY: AttributeKey<Long> = AttributeKey.valueOf("CONNECTION_NUM_KEY")
    }

    private val connectionNum = AtomicLong()

    fun start() {
        val boss = MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory())
        val workers = MultiThreadIoEventLoopGroup(0, NioIoHandler.newFactory())
        try {
            val authenticator = Authenticator(config.authentication)
            val handshakeRecordProfile = FallbackHandshakeRecordModel(config.fallbackDest, workers).learn()
            val fallbackHandlerFactory = FallbackHandlerFactory(
                fallbackDest = config.fallbackDest,
                fallbackBufferConfig = config.buffer.fallback
            )
            val proxyRelaySessionFactory = TcpRelaySessionFactory(config.buffer.proxy)
            val server: Channel = ServerBootstrap()
                .group(boss, workers)
                .channel(NioServerSocketChannel::class.java)
                .childHandler(object : ChannelInitializer<SocketChannel>() {
                    override fun initChannel(ch: SocketChannel) {
                        val connNum = connectionNum.incrementAndGet()
                        logger.info("initChannel called with socket channel = $ch, connectionNum = #$connNum")
                        ch.pipeline().channel().attr(CONNECTION_NUM_KEY).set(connNum)
                        ch.pipeline().channel().attr(STREAM_DIRECTION_KEY).set("down")
                        ch.pipeline().addLast(TrafficCountHandler::class.java.simpleName, TrafficCountHandler)
                        ch.pipeline().addLast(
                            IdleStateHandler::class.java.simpleName,
                            IdleStateHandler(0, 0, 60 * 5)
                        )
                        ch.pipeline().addLast(LoggerHandler::class.java.simpleName, LoggerHandler)
                        val tlsConnectionHandler = RealityTlsConnectionHandler(
                            authenticator = authenticator,
                            handshakeRecordProfile = handshakeRecordProfile,
                            fallbackHandlerFactory = fallbackHandlerFactory,
                            proxyBufferConfig = config.buffer.proxy
                        )
                        ch.pipeline().addLast(
                            RealityTlsConnectionHandler::class.java.simpleName,
                            tlsConnectionHandler
                        )
                        ch.pipeline().addLast(
                            VlessDuplexHandler::class.java.simpleName,
                            VlessDuplexHandler(
                                tlsOuterBypass = tlsConnectionHandler,
                                relaySessionFactory = proxyRelaySessionFactory,
                                proxyBufferConfig = config.buffer.proxy,
                                userPanelService = userPanelService
                            )
                        )
                    }
                })
                .bind(config.port)
                .sync()
                .channel()
            logger.info(
                "Reality server started on port {}" +
                        "\n ServerConfig = {}" +
                        "\n HandshakeRecordProfile = {}",
                config.port,
                config,
                handshakeRecordProfile
            )
            server.closeFuture().sync()
        } finally {
            boss.shutdownGracefully()
            workers.shutdownGracefully()
        }
    }

}