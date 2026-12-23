package org.givashot.reality.handler

import io.netty.buffer.ByteBuf
import io.netty.buffer.ByteBufUtil
import io.netty.channel.*
import io.netty.util.AttributeKey
import org.givashot.reality.RealityServer.Companion.CONNECTION_NUM_KEY
import org.givashot.reality.handler.TrafficCountHandler.INBOUND_BYTES_KEY
import org.givashot.reality.handler.TrafficCountHandler.OUTBOUND_BYTES_KEY
import org.givashot.reality.handler.VlessDuplexHandler.Companion.LOG_TARGET_KEY
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import java.text.DecimalFormat

/**
 * Logger handler, log bytes dump and traffic statistics, depend on [TrafficCountHandler]
 */
@ChannelHandler.Sharable
object LoggerHandler : ChannelDuplexHandler() {

    private const val GB_SIZE = 1024f * 1024 * 1024
    private const val MB_SIZE = 1024f * 1024
    private const val KB_SIZE = 1024f

    private val TLS_DECIMAL_FORMAT: ThreadLocal<DecimalFormat> = ThreadLocal.withInitial {
        DecimalFormat()
    }

    val STREAM_DIRECTION_KEY: AttributeKey<String> =
        AttributeKey.valueOf("${LoggerHandler::class.java.name}.STREAM_DIRECTION_KEY")
    private val ADD_TIME_KEY: AttributeKey<Long> =
        AttributeKey.valueOf("${LoggerHandler::class.java.name}.ADD_TIME_KEY")
    private val CONN_TARGET_LOGGER_KEY: AttributeKey<Logger> =
        AttributeKey.valueOf("${LoggerHandler::class.java.name}.CONN_TARGET_LOGGER_KEY")
    private val CONN_LOGGER_KEY: AttributeKey<Logger> =
        AttributeKey.valueOf("${LoggerHandler::class.java.name}.CONN_LOGGER_KEY")

    private fun Channel.streamDirection(): String {
        return attr(STREAM_DIRECTION_KEY).get()
    }

    private fun Channel.logger(): Logger {
        return if (hasAttr(CONN_TARGET_LOGGER_KEY)) {
            attr(CONN_TARGET_LOGGER_KEY).get()
        } else {
            if (hasAttr(LOG_TARGET_KEY)) {
                attr(CONN_LOGGER_KEY).set(null)
                val connTargetLogger = LoggerFactory.getLogger(
                    "#${attr(CONNECTION_NUM_KEY).get()}" +
                            "#${attr(LOG_TARGET_KEY).get()}#LoggerHandler"
                )
                attr(CONN_TARGET_LOGGER_KEY).set(connTargetLogger)
                connTargetLogger
            } else {
                var connLogger = attr(CONN_LOGGER_KEY).get()
                if (connLogger == null) {
                    connLogger = LoggerFactory.getLogger(
                        "#${attr(CONNECTION_NUM_KEY).get()}#LoggerHandler"
                    )
                    attr(CONN_LOGGER_KEY).set(connLogger)
                }
                connLogger
            }
        }
    }

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        ctx.channel().attr(ADD_TIME_KEY).set(System.currentTimeMillis())
    }

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        logBytesDump(ctx.channel(), "read", msg)
        super.channelRead(ctx, msg)
    }

    override fun channelInactive(ctx: ChannelHandlerContext) {
        val channel = ctx.channel()
        val timeDiff = System.currentTimeMillis() - channel.attr(ADD_TIME_KEY).get()
        val inboundBytes = channel.attr(INBOUND_BYTES_KEY).get()
        val outboundBytes = channel.attr(OUTBOUND_BYTES_KEY).get()
        val avgBytesReadPerSec = if (timeDiff > 0) {
            inboundBytes * 1000 / timeDiff
        } else {
            0
        }
        val avgBytesWritePerSec = if (timeDiff > 0) {
            outboundBytes * 1000 / timeDiff
        } else {
            0
        }
        channel.logger().info(
            "${channel.streamDirection()} channel inactivated, " +
                    "total read ${inboundBytes.formatBytesSize()}, " +
                    "total write ${outboundBytes.formatBytesSize()}, " +
                    "avg read speed: ${avgBytesReadPerSec.formatBytesSize()}/s, " +
                    "avg write speed: ${avgBytesWritePerSec.formatBytesSize()}/s"
        )
        super.channelInactive(ctx)
    }

    override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
        ctx.channel().logger().error("exception caught", cause)
        super.exceptionCaught(ctx, cause)
    }

    override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise?) {
        logBytesDump(ctx.channel(), "write", msg)
        super.write(ctx, msg, promise)
    }

    override fun close(ctx: ChannelHandlerContext, promise: ChannelPromise) {
        ctx.channel().let {
            it.logger().info("${it.streamDirection()} close called")
        }
        super.close(ctx, promise)
    }

    private fun logBytesDump(channel: Channel, direction: String, msg: Any?) {
        if (msg is ByteBuf) {
            channel.logger().atTrace().log {
                "${channel.streamDirection()} {$direction} -> length={${msg.readableBytes()}}, dumpBytes={${
                    ByteBufUtil.hexDump(
                        msg,
                        msg.readerIndex(),
                        msg.readableBytes()
                    )
                }}"
            }
        } else {
            channel.logger().atTrace().log {
                "{$direction} -> {$msg}"
            }
        }
    }

    /**
     * @return a formatted file size string with adaptive pattern
     */
    private fun Long.formatBytesSize(): String {
        return if (this > GB_SIZE) {
            (this / (GB_SIZE)).let {
                it.getAdaptiveFormatter().format(it)
            } + " GB"
        } else if (this > MB_SIZE) {
            (this / (MB_SIZE)).let {
                it.getAdaptiveFormatter().format(it)
            } + " MB"
        } else if (this > KB_SIZE) {
            (this / (KB_SIZE)).let {
                it.getAdaptiveFormatter().format(it)
            } + " KB"
        } else {
            "$this B"
        }
    }

    private fun Float.getAdaptiveFormatter(): DecimalFormat {
        return if (this >= 100) {
            TLS_DECIMAL_FORMAT.get().apply {
                applyPattern("0")
            }
        } else if (this >= 10) {
            TLS_DECIMAL_FORMAT.get().apply {
                applyPattern("0.#")
            }
        } else {
            TLS_DECIMAL_FORMAT.get().apply {
                applyPattern("0.##")
            }
        }
    }

}