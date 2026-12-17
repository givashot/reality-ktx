package org.givashot.reality.fallback

import io.netty.buffer.ByteBuf
import io.netty.channel.ChannelDuplexHandler
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelPromise
import org.givashot.reality.buffer.NettyTlsByteBufAllocator
import org.givashot.tls.constant.TLS_CONTENT_TYPE_APPLICATION_DATA
import org.givashot.tls.constant.TLS_CONTENT_TYPE_HANDSHAKE
import org.givashot.tls.constant.TLS_HANDSHAKE_CONTENT_TYPE_SERVER_HELLO
import org.givashot.tls.handshake.HandshakeMessageDecoder
import org.givashot.tls.handshake.parseServerHello
import org.givashot.tls.record.TlsRecord
import org.givashot.tls.record.TlsRecordDecoder
import java.nio.ByteBuffer

/**
 * Passively observes the TLS records of a connection without consuming or modifying any bytes.
 *
 * Captures the ServerHello extension order and the length of every inbound 0x17 record received
 * before the first outbound 0x17 record (our own Finished) is written.
 */
internal class RecordSniffingHandler : ChannelDuplexHandler() {

    private lateinit var inboundDecoder: TlsRecordDecoder
    private lateinit var outboundDecoder: TlsRecordDecoder
    private lateinit var handshakeDecoder: HandshakeMessageDecoder
    private val applicationDataPayloadLengths = mutableListOf<Int>()

    @Volatile
    var serverHelloExtensionOrder: List<Int>? = null
        private set

    @Volatile
    private var capturingDone = false

    val applicationDataRecordPayloadLengths: List<Int>
        get() = applicationDataPayloadLengths.toList()

    override fun handlerAdded(ctx: ChannelHandlerContext) {
        val allocator = NettyTlsByteBufAllocator(ctx.alloc())
        inboundDecoder = TlsRecordDecoder(allocator)
        outboundDecoder = TlsRecordDecoder(allocator)
        handshakeDecoder = HandshakeMessageDecoder(allocator)
    }

    override fun channelRead(ctx: ChannelHandlerContext, msg: Any) {
        if (!capturingDone && msg is ByteBuf) {
            sniff {
                val tlsRecords = inboundDecoder.feed(msg.nioBuffer())
                try {
                    tlsRecords.forEach(::onInboundRecord)
                } finally {
                    tlsRecords.forEach { it.close() }
                }
            }
        }
        ctx.fireChannelRead(msg)
    }

    override fun write(ctx: ChannelHandlerContext, msg: Any, promise: ChannelPromise) {
        if (!capturingDone && msg is ByteBuf) {
            sniff {
                val records = outboundDecoder.feed(msg.nioBuffer())
                try {
                    if (records.any { it.contentType == TLS_CONTENT_TYPE_APPLICATION_DATA }) capturingDone = true
                } finally {
                    records.forEach { it.close() }
                }
            }
        }
        ctx.write(msg, promise)
    }

    override fun channelInactive(ctx: ChannelHandlerContext?) {
        super.channelInactive(ctx)
        inboundDecoder.release()
        outboundDecoder.release()
        handshakeDecoder.release()
    }

    private fun onInboundRecord(record: TlsRecord) {
        when (record.contentType) {
            TLS_CONTENT_TYPE_APPLICATION_DATA -> applicationDataPayloadLengths += record.payloadLength
            TLS_CONTENT_TYPE_HANDSHAKE -> {
                if (serverHelloExtensionOrder == null) {
                    onHandshakeFragment(record.payload)
                }
            }
        }
    }

    private fun onHandshakeFragment(fragment: ByteBuffer) {
        val messages = handshakeDecoder.feed(fragment)
        try {
            val serverHello = messages.firstOrNull { it.type == TLS_HANDSHAKE_CONTENT_TYPE_SERVER_HELLO }
                ?: return
            serverHelloExtensionOrder = serverHello.parseServerHello().extensionOrder
        } finally {
            messages.forEach { it.close() }
        }
    }

    // Non-TLS or malformed bytes end the sniffing; the pipeline itself must never be affected.
    private inline fun sniff(action: () -> Unit) {
        try {
            action()
        } catch (_: Exception) {
            capturingDone = true
        }
    }
}
