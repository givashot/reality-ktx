package org.givashot.reality.handler

import io.netty.buffer.ByteBuf
import io.netty.buffer.ByteBufUtil
import io.netty.channel.ChannelDuplexHandler
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelPromise
import org.givashot.reality.RealityServer.Companion.CONNECTION_NUM_KEY
import org.givashot.reality.handler.VlessDuplexHandler.Companion.LOG_TARGET_KEY
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import java.text.DecimalFormat

class LoggerHandler(private val streamName: String) : ChannelDuplexHandler() {

    private companion object {
        const val GB_SIZE = 1024f * 1024 * 1024
        const val MB_SIZE = 1024f * 1024
        const val KB_SIZE = 1024f

        val TLS_DECIMAL_FORMAT: ThreadLocal<DecimalFormat> = ThreadLocal.withInitial {
            DecimalFormat()
        }
    }

    private var context: ChannelHandlerContext? = null
    private var connLogger: Logger? = null
    private var connTargetLogger: Logger? = null
    private var initTime = 0L
    private var inboundBytesLen = 0L
    private var outboundBytesLen = 0L

    private val logger: Logger
        get() {
            return if (connTargetLogger != null) {
                connTargetLogger!!
            } else {
                if (context!!.channel().hasAttr(LOG_TARGET_KEY)) {
                    connLogger = null
                    connTargetLogger = LoggerFactory.getLogger(
                        "#${context!!.channel().attr(CONNECTION_NUM_KEY).get()}" +
                                "#${context!!.channel().attr(LOG_TARGET_KEY).get()}#LoggerHandler"
                    )
                    connTargetLogger!!
                } else {
                    if (connLogger == null) {
                        connLogger = LoggerFactory.getLogger(
                            "#${context!!.channel().attr(CONNECTION_NUM_KEY).get()}#LoggerHandler"
                        )
                    }
                    connLogger!!
                }
            }
        }

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        context = ctx
        initTime = System.currentTimeMillis()
    }

    override fun channelRead(ctx: ChannelHandlerContext?, msg: Any?) {
        logBytesDump("read", msg)
        if (msg is ByteBuf) {
            inboundBytesLen += msg.readableBytes()
            if (logger.isTraceEnabled) {
                val curTime = System.currentTimeMillis()
                if (curTime - initTime >= 5000L) {
                    val avgBytesReadPerSec = inboundBytesLen * 1000 / (curTime - initTime)
                    logger.trace("$streamName read speed: ${avgBytesReadPerSec.formatBytesSize()}/s")
                }
            }
        }
        super.channelRead(ctx, msg)
    }

    override fun channelInactive(ctx: ChannelHandlerContext?) {
        val timeDiff = System.currentTimeMillis() - initTime
        val avgBytesReadPerSec = if (timeDiff > 0 ) {
            inboundBytesLen * 1000 / timeDiff
        } else {
            0
        }
        val avgBytesWritePerSec = if (timeDiff > 0 ) {
            outboundBytesLen * 1000 / timeDiff
        } else {
            0
        }
        logger.info(
            "$streamName channel inactivated, total read ${inboundBytesLen.formatBytesSize()}, " +
                    "total write ${outboundBytesLen.formatBytesSize()}, " +
                    "avg read speed: ${avgBytesReadPerSec.formatBytesSize()}/s, " +
                    "avg write speed: ${avgBytesWritePerSec.formatBytesSize()}/s"
        )
        super.channelInactive(ctx)
    }

    override fun write(ctx: ChannelHandlerContext?, msg: Any?, promise: ChannelPromise?) {
        logBytesDump("write", msg)
        if (msg is ByteBuf) {
            outboundBytesLen += msg.readableBytes()
            if (logger.isTraceEnabled) {
                val curTime = System.currentTimeMillis()
                if (curTime - initTime >= 5000L) {
                    val avgBytesWritePerSec = outboundBytesLen * 1000 / (curTime - initTime)
                    logger.trace("$streamName write speed: ${avgBytesWritePerSec.formatBytesSize()}/s")
                }
            }
        }
        super.write(ctx, msg, promise)
    }

    override fun close(ctx: ChannelHandlerContext?, promise: ChannelPromise?) {
        logger.info("$streamName close called")
        super.close(ctx, promise)
    }

    private fun logBytesDump(direction: String, msg: Any?) {
        if (msg is ByteBuf) {
            logger.atTrace().log {
                "$streamName {$direction} -> length={${msg.readableBytes()}}, dumpBytes={${
                    ByteBufUtil.hexDump(
                        msg,
                        msg.readerIndex(),
                        msg.readableBytes()
                    )
                }}"
            }
        } else {
            logger.atTrace().log {
                "{$direction} -> {$msg}"
            }
        }
    }

    /**
     * @return a formatted file size string with adaptive pattern
     */
    fun Long.formatBytesSize(): String {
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