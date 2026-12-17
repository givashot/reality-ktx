package org.givashot.tls.handshake

import org.givashot.tls.buffer.TlsByteBuf
import java.nio.ByteBuffer

class ServerHello(
    val legacyVersion: Int,
    val random: TlsByteBuf,
    val sessionId: ByteBuffer,
    val cipherSuite: Int,
    /**
     * Extensions in wire/insertion order.
     */
    val extensions: LinkedHashMap<Int, TlsByteBuf>,
) : AutoCloseable {

    val extensionOrder: List<Int> get() = extensions.keys.toList()

    override fun close() {
        random.close()
        extensions.values.forEach { it.close() }
    }
}
