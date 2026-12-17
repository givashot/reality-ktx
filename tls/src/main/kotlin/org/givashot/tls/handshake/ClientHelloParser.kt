package org.givashot.tls.handshake

import org.givashot.tls.connection.DecodeErrorException
import org.givashot.tls.constant.TLS_HANDSHAKE_CONTENT_TYPE_CLIENT_HELLO
import org.givashot.tls.ext.read2Slice
import org.givashot.tls.ext.readUint16
import java.nio.ByteBuffer
import java.nio.ByteOrder

private fun ByteBuffer.requireRemaining(length: Int, field: String) {
    if (remaining() < length) throw DecodeErrorException("ClientHello $field is truncated")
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
 * Parse to ClientHello on the receiver [HandshakeMessage],
 * Ownship of the HandshakeMessage's encodeMessage will transfer to ClientHello after parse
 *
 * @return the client hello
 * @throws DecodeErrorException
 */
fun HandshakeMessage.parse2ClientHello(): ClientHelloP {
    if (type != TLS_HANDSHAKE_CONTENT_TYPE_CLIENT_HELLO) {
        throw DecodeErrorException("Handshake message is not a ClientHello: type=$type")
    }

    val body = body.order(ByteOrder.BIG_ENDIAN)
    if (body.remaining() < 35) {
        throw DecodeErrorException("ClientHello is truncated")
    }
    val legacyVersion = body.readUint16("legacy_version")

    val random = body.read2Slice(32, "random")

    val sessionIdLen = body.readUint8("session ID length")
    if (sessionIdLen > 32) throw DecodeErrorException("ClientHello session ID is too large")
    val sessionId = body.read2Slice(sessionIdLen, "session ID")

    val cipherSuitesByteLen = body.readUint16("cipher_suites length")
    if (cipherSuitesByteLen < 2 || cipherSuitesByteLen % 2 != 0) {
        throw DecodeErrorException("ClientHello cipher_suites length is invalid: $cipherSuitesByteLen")
    }
    body.requireRemaining(cipherSuitesByteLen, "cipher_suites")
    val cipherSuitesBuffer = body.read2Slice(cipherSuitesByteLen, "cipher_suites")
    val cipherSuites = IntArray(cipherSuitesByteLen / 2) { cipherSuitesBuffer.readUint16("cipher_suites") }

    val compressionLen = body.readUint8("compression_methods length")
    if (compressionLen < 1) throw DecodeErrorException("ClientHello compression_methods length is invalid: $compressionLen")
    val compressionMethods = body.read2Slice(compressionLen, "compression_methods")

    val extensions = LinkedHashMap<Int, ByteBuffer>()
    if (body.hasRemaining()) {
        val extensionsLen = body.readUint16("extensions length")
        if (extensionsLen != body.remaining()) throw DecodeErrorException("ClientHello extensions length mismatch")
        val extensionsBuffer = body.read2Slice(extensionsLen, "extensions")
        while (extensionsBuffer.hasRemaining()) {
            val extType = extensionsBuffer.readUint16("extension header")
            val extLen = extensionsBuffer.readUint16("extension header")
            if (extensions.containsKey(extType)) {
                throw DecodeErrorException("Duplicate ClientHello extension: $extType")
            }
            extensions[extType] = extensionsBuffer.read2Slice(extLen, "extension")
        }
    }

    return ClientHelloP(
        legacyVersion = legacyVersion,
        random = random,
        sessionId = sessionId,
        cipherSuites = cipherSuites,
        compressionMethods = compressionMethods,
        extensions = extensions,
        encodedMessage = encodedMessage
    )
}
