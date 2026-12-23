package org.givashot.reality.relay

import io.netty.buffer.ByteBuf
import io.netty.channel.Channel
import io.netty.handler.traffic.AbstractTrafficShapingHandler
import io.netty.util.AttributeKey
import org.slf4j.LoggerFactory
import java.util.*
import java.util.concurrent.atomic.AtomicLong

class TcpRelaySession internal constructor(
    logTagPrefix: String,
    private val downstream: Channel,
    private val lowReadBufferMark: Int,
    private val highReadBufferMark: Int,
    private val globalCacheSize: AtomicLong,
    private val maxGlobalCacheSize: Long,
) {

    private companion object {
        val READ_SUSPENDED: AttributeKey<Boolean?> =
            AttributeKey.valueOf(AbstractTrafficShapingHandler::class.java.getName() + ".READ_SUSPENDED")
    }

    private val logger = LoggerFactory.getLogger("$logTagPrefix#TcpRelaySession")

    private val downstreamPendingWrites = ArrayDeque<ByteBuf>()
    private val upstreamPendingWrites = ArrayDeque<ByteBuf>()
    private var upstream: Channel? = null
    var closed: Boolean = false
        private set
    var downstreamCachedInboundByteSize: Long = 0

    fun enqueueDownstreamBytes(bytes: ByteBuf) {
        if (!bytes.isReadable) {
            bytes.release()
            return
        }
        if (closed) {
            bytes.release()
            return
        }
        if (upstream.writable()) {
            upstream!!.writeAndFlush(bytes)
        } else {
            downstream.addPendingWrites(bytes)
        }
    }

    fun enqueueUpstreamBytes(bytes: ByteBuf) {
        val upstream = checkNotNull(upstream)
        if (!bytes.isReadable) {
            bytes.release()
            return
        }
        if (closed) {
            bytes.release()
            return
        }

        if (downstream.writable()) {
            downstream.writeAndFlush(bytes)
        } else {
            upstream.addPendingWrites(bytes)
        }
    }

    fun upstreamConnected(upstream: Channel) {
        logger.info("up connected")
        if (closed) {
            upstream.close()
            return
        }
        this@TcpRelaySession.upstream = upstream
        if (upstream.writable()) {
            downstream.drainPendingWrites()
        }
    }

    fun downstreamWritabilityChanged() {
        logger.info("down writable changed, writable = ${downstream.isWritable}, netty pending = ${downstream.nettyPendingWrites()}")
        if (downstream.writable()) {
            upstream?.drainPendingWrites()
        }
    }

    fun upstreamWritabilityChanged() {
        val upstream = checkNotNull(upstream)
        logger.info("up writable changed, writable = ${upstream.isWritable}, netty pending = ${upstream.nettyPendingWrites()}")
        if (upstream.writable()) {
            downstream.drainPendingWrites()
        }
    }

    fun failed(reason: String, cause: Throwable? = null) {
        if (closed) return
        closed = true
        if (cause == null) {
            logger.warn("relay session failed: $reason")
        } else {
            logger.warn("relay session failed: $reason", cause)
        }
        closeChannels()
    }

    fun downstreamClosed() {
        if (closed) return
        closed = true
        closeChannels()
    }

    fun upstreamClosed() {
        if (closed) return
        closed = true
        closeChannels()
    }

    private fun Channel?.writable(): Boolean {
        return this != null && this.isActive && this.isWritable
    }

    private fun Channel?.nettyPendingWrites(): Long {
        return this?.unsafe()?.outboundBuffer()?.totalPendingWriteBytes() ?: 0L
    }

    private fun Channel.addPendingWrites(bytes: ByteBuf) {
        val pendingWrites = if (this == downstream) downstreamPendingWrites else upstreamPendingWrites
        pendingWrites.addLast(bytes)
        val curGlobalCacheSize = globalCacheSize.addAndGet(bytes.readableBytes().toLong())
        val pendingWritesLen = pendingWrites.totalLen()
        logger.atDebug().log {
            if (this == downstream) {
                "down add pending writes, total cache = $pendingWritesLen, up netty pending = ${upstream.nettyPendingWrites()}"
            } else {
                "up add pending writes, total cache = $pendingWritesLen, down netty pending = ${downstream.nettyPendingWrites()}"
            }
        }
        if (pendingWritesLen >= highReadBufferMark || curGlobalCacheSize >= maxGlobalCacheSize) {
            setAutoRead(false)
        }
    }

    private fun Channel.drainPendingWrites() {
        val pendingWrites = if (this == downstream) downstreamPendingWrites else upstreamPendingWrites
        val target = if (this == downstream) upstream else downstream
        if (closed || target == null || !target.writable()) return
        val holdName = if (this == downstream) "down" else "up"
        val targetName = if (this == downstream) "up" else "down"
        logger.atDebug().log {
            "start drain from $holdName, cache pending = ${pendingWrites.totalLen()}, " +
                    "$targetName writable = ${target.writable()}, $targetName netty pending = ${target.nettyPendingWrites()}"
        }
        var pendingSizeDrained = 0L
        while (pendingWrites.isNotEmpty() && target.writable()) {
            val bytes = pendingWrites.removeFirst()
            pendingSizeDrained += bytes.readableBytes().toLong()
            target.write(bytes)
        }
        target.flush()
        val afterWritesLen = pendingWrites.totalLen()
        logger.atDebug().log {
            "end drain from $holdName, cache pending = $afterWritesLen, " +
                    "$targetName writable = ${target.writable()}, $targetName netty pending = ${target.nettyPendingWrites()}"
        }
        if (afterWritesLen <= lowReadBufferMark
            && globalCacheSize.addAndGet(0 - pendingSizeDrained) < maxGlobalCacheSize
        ) {
            val readSuspended = attr(READ_SUSPENDED).get()
            if (readSuspended != true) {
                setAutoRead(true)
            }
        }
    }

    private fun Channel.setAutoRead(enabled: Boolean) {
        if (config().isAutoRead != enabled) {
            config().isAutoRead = enabled
            val logMsg = if (this == downstream) {
                "downstream set autoRead to $enabled, cur pending writes len = ${downstreamPendingWrites.totalLen()}, " +
                        "cur global cache size = ${globalCacheSize.get()}"
            } else {
                "upstream set autoRead to $enabled, cur pending writes len = ${upstreamPendingWrites.totalLen()}, " +
                        "cur global cache size = ${globalCacheSize.get()}"
            }
            logger.info(logMsg)
        }
    }

    private fun ArrayDeque<ByteBuf>.totalLen(): Int = sumOf { it.readableBytes() }

    private fun releasePendingWrites() {
        var pendingSize = 0L
        downstreamPendingWrites.removeIf {
            it.release()
            pendingSize += it.readableBytes().toLong()
            true
        }
        downstreamCachedInboundByteSize = pendingSize
        upstreamPendingWrites.removeIf {
            it.release()
            pendingSize += it.readableBytes().toLong()
            true
        }
        globalCacheSize.addAndGet(0 - pendingSize)
    }

    private fun closeChannels() {
        releasePendingWrites()
        if (downstream.isActive) {
            logger.info("manual close down")
            downstream.close()
        }
        upstream?.let {
            if (it.isActive) {
                logger.info("manual close up")
                it.close()
            }
        }
    }

}