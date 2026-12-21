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
import org.givashot.reality.config.configureLogging
import org.givashot.reality.config.loadAppConfig
import org.givashot.reality.fallback.FallbackHandlerFactory
import org.givashot.reality.fallback.FallbackHandshakeRecordModel
import org.givashot.reality.handler.LoggerHandler
import org.givashot.reality.handler.RealityTlsConnectionHandler
import org.givashot.reality.handler.VlessDuplexHandler
import org.givashot.reality.relay.TcpRelaySessionFactory
import org.slf4j.LoggerFactory
import java.util.concurrent.atomic.AtomicLong


val CONNECTION_NUM_KEY: AttributeKey<Long> = AttributeKey.valueOf("CONNECTION_NUM_KEY")

fun main() {
    val appConfig = loadAppConfig()
    configureLogging(appConfig)
    val logger = LoggerFactory.getLogger("org.givashot.reality.AppServer")
    val boss = MultiThreadIoEventLoopGroup(1, NioIoHandler.newFactory())
    val workers = MultiThreadIoEventLoopGroup(0, NioIoHandler.newFactory())
    try {
        val authenticator = Authenticator(
            appConfig.server.reality
        )
        val handshakeRecordProfile = FallbackHandshakeRecordModel(appConfig.server.fallbackDest, workers).learn()
        val fallbackHandlerFactory = FallbackHandlerFactory(
            fallbackDest = appConfig.server.fallbackDest,
            fallbackBufferConfig = appConfig.server.buffer.fallback
        )
        val proxyRelaySessionFactory = TcpRelaySessionFactory(appConfig.server.buffer.proxy)
        val connectionNum = AtomicLong()
        val server: Channel = ServerBootstrap()
            .group(boss, workers)
            .channel(NioServerSocketChannel::class.java)
            .childHandler(object : ChannelInitializer<SocketChannel>() {
                override fun initChannel(ch: SocketChannel) {
                    val connNum = connectionNum.incrementAndGet()
                    logger.info("initChannel called with socket channel = $ch, connectionNum = #$connNum")
                    ch.pipeline().channel().attr(CONNECTION_NUM_KEY).set(connNum)
                    ch.pipeline().addLast(
                        IdleStateHandler::class.java.simpleName,
                        IdleStateHandler(0, 0, 60 * 5)
                    )
                    ch.pipeline().addLast(LoggerHandler::class.java.simpleName, LoggerHandler("down"))
                    val tlsConnectionHandler = RealityTlsConnectionHandler(
                        authenticator = authenticator,
                        handshakeRecordProfile = handshakeRecordProfile,
                        fallbackHandlerFactory = fallbackHandlerFactory,
                        proxyBufferConfig = appConfig.server.buffer.proxy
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
                            proxyBufferConfig = appConfig.server.buffer.proxy
                        )
                    )
                }
            })
            .bind(appConfig.server.port)
            .sync()
            .channel()
        logger.info(
            "Reality server started on port {}, " +
                    "\n AppConfig = {}" +
                    "\n handshakeRecordProfile = {}",
            appConfig.server.port,
            appConfig,
            handshakeRecordProfile
        )
        server.closeFuture().sync()
    } finally {
        boss.shutdownGracefully()
        workers.shutdownGracefully()
    }
}
