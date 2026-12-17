package org.givashot.tls.handshake

import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.buffer.TlsByteBufQueue
import org.givashot.tls.constant.TLS_HANDSHAKE_HEADER_LENGTH
import java.nio.ByteBuffer

/**
 * Handshake messages are small and only reassembled once per connection, so this stays on [ByteArray] (the
 * default, heap-backed [TlsByteBufQueue]) rather than threading a pooled/direct allocator through the handshake path.
 */
class HandshakeMessageDecoder(allocator: TlsByteBufAllocator) {

    private val buffered = TlsByteBufQueue(allocator)

    fun feed(fragment: ByteBuffer): List<HandshakeMessage> {
        if (!fragment.hasRemaining()) return emptyList()
        buffered.append(fragment)
        val messages = ArrayList<HandshakeMessage>()
        try {
            while (buffered.size >= TLS_HANDSHAKE_HEADER_LENGTH) {
                val type = buffered[0].toInt() and 0xFF
                val bodyLength = ((buffered[1].toInt() and 0xFF) shl 16) or
                        ((buffered[2].toInt() and 0xFF) shl 8) or
                        (buffered[3].toInt() and 0xFF)
                val messageLength = TLS_HANDSHAKE_HEADER_LENGTH + bodyLength
                checkInboundMessage(bodyLength)
                if (buffered.size < messageLength) break

                val encoded = buffered.copyRange(0, messageLength)
                messages += HandshakeMessage(
                    type = type,
                    encodedMessage = encoded,
                )
                buffered.discard(messageLength)
            }
        } catch (e: Exception) {
            messages.forEach { it.close() }
            throw e
        }
        return messages
    }

    fun release() {
        buffered.release()
    }
}
