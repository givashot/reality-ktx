package org.givashot.tls.handshake

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.constant.*
import org.givashot.tls.ext.*
import java.nio.ByteBuffer

/**
 * ClientHello for parse
 */
class ClientHelloP(
    val legacyVersion: Int,
    val random: ByteBuffer,
    val sessionId: ByteBuffer,
    val cipherSuites: IntArray,
    val compressionMethods: ByteBuffer,
    val extensions: Map<Int, ByteBuffer>,
    val encodedMessage: TlsByteBuf,
) : AutoCloseable {

    /**
     * extract sni from extensions
     */
    val sni: String? by lazy {
        val ext = extensions[TLS_HANDSHAKE_EXTENSION_SERVER_NAME_KEY]
            ?.duplicate()
            ?: return@lazy null
        if (ext.remaining() < 2) return@lazy null
        val listLen = ext.readUint16()
        if (listLen != ext.remaining()) return@lazy null
        while (ext.hasRemaining()) {
            if (ext.remaining() < 3) return@lazy null
            val nameType = ext.get().toInt() and 0xFF
            val nameLen = ext.readUint16()
            if (nameLen > ext.remaining()) return@lazy null
            if (nameType == TLS_HANDSHAKE_SERVER_NAME_HOST_NAME) {
                return@lazy ext.read2ByteArray().decodeToString()
            }
            ext.skip(nameLen)
        }
        null
    }

    /**
     * extract x25519 key share from extensions
     */
    val clientX25519PubKey: ByteArray? by lazy {
        val ext = extensions[TLS_HANDSHAKE_EXTENSION_KEY_SHARE_KEY]
            ?.duplicate()
            ?: return@lazy null
        if (ext.remaining() < 2) return@lazy null
        val sharesLen = ext.readUint16()
        if (sharesLen != ext.remaining()) return@lazy null
        while (ext.hasRemaining()) {
            if (ext.remaining() < 4) return@lazy null
            val group = ext.readUint16()
            val keyLen = ext.readUint16()
            if (keyLen > ext.remaining()) return@lazy null
            if (group == TLS_NAMED_GROUP_X25519 && keyLen == 32) {
                return@lazy ext.read2Slice(keyLen).read2ByteArray()
            }
            ext.skip(keyLen)
        }
        null
    }

    /**
     * check whether tls 1.3 is supported in the extensions
     */
    val supportsTls13: Boolean by lazy {
        val ext = extensions[TLS_HANDSHAKE_EXTENSION_SUPPORTED_VERSIONS_KEY]
            ?.duplicate()
            ?: return@lazy false
        if (!ext.hasRemaining()) return@lazy false
        val len = ext.get().toInt() and 0xFF
        if (len < 2 || len % 2 != 0 || len != ext.remaining()) return@lazy false
        while (ext.hasRemaining()) {
            if (ext.readUint16() == TLS_VERSION_1_3) return@lazy true
        }
        false
    }

    /**
     * Aad with zeroed session id
     *
     * @return the byte buffer which contains zero session id and the other are copy from encodedMessage
     */
    fun aadWithZeroedSessionId(allocator: TlsByteBufAllocator): TlsByteBuf {
        return encodedMessage.buffer.duplicate().let { src ->
            // copy to a new bytebuf and fill sessionId with 0
            allocator.allocate(src.remaining()).bufferApply {
                put(src)
                val sessionIdLen = sessionId.remaining()
                put(
                    TLS_HANDSHAKE_SESSION_ID_OFFSET_BASE_MESSAGE,
                    zeroPadding(sessionIdLen), 0, sessionIdLen
                )
                rewind()
            }
        }
    }

    override fun close() = encodedMessage.close()

}
