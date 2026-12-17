package org.givashot.tls.handshake

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.constant.TLS_HANDSHAKE_HEADER_LENGTH
import java.nio.ByteBuffer

data class HandshakeMessage(
    val type: Int,
    /**
     * include head + body
     */
    val encodedMessage: TlsByteBuf,
) : AutoCloseable {

    val body: ByteBuffer
        get() = encodedMessage.buffer.slice(
            TLS_HANDSHAKE_HEADER_LENGTH,
            encodedMessage.buffer.remaining() - TLS_HANDSHAKE_HEADER_LENGTH
        )

    override fun close() = encodedMessage.close()
}
