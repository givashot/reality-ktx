package org.givashot.tls.handshake

import org.givashot.tls.connection.DecodeErrorException
import org.givashot.tls.constant.TLS_HANDSHAKE_CONTENT_TYPE_SERVER_HELLO
import org.givashot.tls.ext.read2Slice
import org.givashot.tls.ext.readUint16
import java.nio.ByteBuffer
import java.nio.ByteOrder

private fun ByteBuffer.requireRemaining(length: Int, field: String) {
    if (remaining() < length) throw DecodeErrorException("ServerHello $field is truncated")
}

private fun ByteBuffer.readUint8(field: String): Int {
    requireRemaining(1, field)
    return get().toInt() and 0xFF
}

private fun ByteBuffer.readUint16(field: String): Int {
    requireRemaining(2, field)
    return readUint16()
}

private fun ByteBuffer.read2Slice(length: Int, field: String): ByteBuffer {
    requireRemaining(length, field)
    return read2Slice(length).order(ByteOrder.BIG_ENDIAN)
}

/**
 * Parses a ServerHello
 */
fun HandshakeMessage.parseServerHello(): ServerHelloP {
    if (type != TLS_HANDSHAKE_CONTENT_TYPE_SERVER_HELLO) {
        throw DecodeErrorException("Handshake message is not a ServerHello: type=$type")
    }

    val body = body.order(ByteOrder.BIG_ENDIAN)
    if (body.remaining() < 35) {
        throw DecodeErrorException("ServerHello is truncated")
    }
    val legacyVersion = body.readUint16("legacy_version")
    val random = body.read2Slice(32, "random")

    val sessionIdLen = body.readUint8("session ID length")
    if (sessionIdLen > 32) throw DecodeErrorException("ServerHello session ID is too large")
    val sessionId = body.read2Slice(sessionIdLen, "session ID")
    val cipherSuite = body.readUint16("cipher_suite")
    body.readUint8("compression_method")

    val extensions = LinkedHashMap<Int, ByteBuffer>()
    if (body.hasRemaining()) {
        val extensionsLen = body.readUint16("extensions length")
        if (extensionsLen != body.remaining()) throw DecodeErrorException("ServerHello extensions length mismatch")
        val extensionsBuffer = body.read2Slice(extensionsLen, "extensions")
        while (extensionsBuffer.hasRemaining()) {
            val extType = extensionsBuffer.readUint16("extension header")
            val extLen = extensionsBuffer.readUint16("extension header")
            if (extensions.containsKey(extType)) {
                throw DecodeErrorException("Duplicate ServerHello extension: $extType")
            }
            extensions[extType] = extensionsBuffer.read2Slice(extLen, "extension")
        }
    }

    return ServerHelloP(
        legacyVersion = legacyVersion,
        random = random,
        sessionId = sessionId,
        cipherSuite = cipherSuite,
        extensions = extensions,
    )
}
