package org.givashot.tls.handshake

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.connection.DecodeErrorException
import org.givashot.tls.connection.IllegalParameterException
import org.givashot.tls.constant.*
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.Signature

/**
 * TLS 1.3 handshake wire format: message framing, cross-record reassembly, and encoding/decoding of message bodies.
 * Holds nothing but reassembly buffers. Knows nothing about states, secrets, transcripts or keys.
 */
internal class Tls13HandshakeCodec(private val allocator: TlsByteBufAllocator) {

    private companion object {
        val CERTIFICATE_VERIFY_PADDING = ByteArray(64) { 0x20 }
        val SERVER_CERTIFICATE_VERIFY_CONTEXT = "TLS 1.3, server CertificateVerify".toByteArray(Charsets.US_ASCII)
    }

    private val decoder = HandshakeMessageDecoder(allocator)

    fun feed(fragment: ByteBuffer): List<HandshakeMessage> = decoder.feed(fragment)

    fun release() {
        decoder.release()
    }

    /**
     * Parses a complete ClientHello handshake message (4-byte header included).
     */
    fun parseClientHello(message: HandshakeMessage): ClientHelloP = message.parse2ClientHello()

    /**
     * Returns the verify_data, which must be exactly [verifyDataLength] bytes (the hash length of the suite).
     */
    fun parseFinished(message: HandshakeMessage, verifyDataLength: Int): ByteBuffer {
        if (message.body.remaining() != verifyDataLength) {
            throw DecodeErrorException(
                "Malformed Finished: verify_data must be $verifyDataLength bytes, got ${message.body.remaining()}"
            )
        }
        return message.body
    }

    fun parseKeyUpdate(message: HandshakeMessage): KeyUpdate {
        if (message.body.remaining() != 1) {
            throw DecodeErrorException("Malformed KeyUpdate: body must contain exactly one byte")
        }
        val requestUpdate = message.body.get().toInt() and 0xFF
        if (requestUpdate != TLS_HANDSHAKE_KEY_UPDATE_NOT_REQUESTED && requestUpdate != TLS_HANDSHAKE_KEY_UPDATE_REQUESTED) {
            throw IllegalParameterException("KeyUpdate has an invalid request value: $requestUpdate")
        }
        return KeyUpdate(requestUpdate)
    }

    fun encodeServerHello(
        serverHello: ServerHello,
        extensionOrder: List<Int> = serverHello.extensionOrder
    ): TlsByteBuf {
        serverHello.checkOutboundServerHello()
        val typesInOrder = if (extensionOrder.isEmpty()) {
            serverHello.extensions.keys
        } else {
            extensionOrder.distinct().filter { it in serverHello.extensions } +
                    serverHello.extensions.keys.filter { it !in extensionOrder }
        }
        var extensionsLength = 0L
        serverHello.extensions.values.forEach { data ->
            extensionsLength += 4L + data.buffer.remaining()
        }
        val sessionId = serverHello.sessionId
        val bodyLength = 2 + 32 + 1 + sessionId.remaining() + 2 + 1 + 2 + extensionsLength.toInt()
        return tlsHandshakeMessage(TLS_HANDSHAKE_CONTENT_TYPE_SERVER_HELLO, bodyLength) { body ->
            body.putShort(serverHello.legacyVersion.toShort())
            body.put(serverHello.random.buffer)
            body.put(sessionId.remaining().toByte())
            body.put(sessionId)
            body.putShort(serverHello.cipherSuite.toShort())
            body.put(0)
            body.putShort(extensionsLength.toShort())
            typesInOrder.forEach { type ->
                val data = checkNotNull(serverHello.extensions[type])
                body.putShort(type.toShort())
                body.putShort(data.buffer.remaining().toShort())
                body.put(data.buffer)
            }
        }
    }

    fun encodeEncryptedExtensions(data: EncryptedExtensionsData): TlsByteBuf {
        var extensionsLength = 0L
        data.extensions.values.forEach { extensionData ->
            extensionsLength += 4L + extensionData.buffer.remaining()
        }
        val bodyLength = 2 + extensionsLength.toInt()
        return tlsHandshakeMessage(TLS_HANDSHAKE_CONTENT_TYPE_ENCRYPTED_EXTENSIONS, bodyLength) { body ->
            body.putShort(extensionsLength.toShort())
            data.extensions.forEach { (type, extensionData) ->
                body.putShort(type.toShort())
                body.putShort(extensionData.buffer.remaining().toShort())
                body.put(extensionData.buffer)
            }
        }
    }

    fun encodeCertificate(certificateData: CertificateData): TlsByteBuf {
        require(certificateData.certificateChain.isNotEmpty())
        var certificateListLength = 0L
        certificateData.certificateChain.forEach { certificate ->
            certificateListLength += 5L + certificate.buffer.remaining()
        }
        val bodyLength = (4L + certificateListLength).toInt()
        return tlsHandshakeMessage(TLS_HANDSHAKE_CONTENT_TYPE_CERTIFICATE, bodyLength) { body ->
            body.put(0)
            body.put((certificateListLength ushr 16).toByte())
            body.put((certificateListLength ushr 8).toByte())
            body.put(certificateListLength.toByte())
            certificateData.certificateChain.forEach { certificate ->
                val size = certificate.buffer.remaining()
                body.put((size ushr 16).toByte())
                body.put((size ushr 8).toByte())
                body.put(size.toByte())
                body.put(certificate.buffer)
                body.putShort(0)
            }
        }
    }

    fun encodeCertificateVerify(certificate: CertificateData, transcriptHash: ByteArray): TlsByteBuf {
        require(certificate.signatureScheme in 0..0xFFFF)
        val signer = Signature.getInstance(certificate.jcaSignatureAlgorithm)
        signer.initSign(certificate.privateKey)
        signer.update(CERTIFICATE_VERIFY_PADDING)
        signer.update(SERVER_CERTIFICATE_VERIFY_CONTEXT)
        signer.update(0b0)
        signer.update(transcriptHash)
        val signature = signer.sign()
        val bodyLength = 4 + signature.size
        return tlsHandshakeMessage(TLS_HANDSHAKE_CONTENT_TYPE_CERTIFICATE_VERIFY, bodyLength) { body ->
            body.putShort(certificate.signatureScheme.toShort())
            body.putShort(signature.size.toShort())
            body.put(signature)
        }
    }

    fun encodeFinished(verifyData: ByteArray): TlsByteBuf {
        return tlsHandshakeMessage(TLS_HANDSHAKE_CONTENT_TYPE_FINISH, verifyData.size) {
            it.put(verifyData)
        }
    }

    fun encodeKeyUpdate(requestPeer: Boolean): TlsByteBuf {
        return tlsHandshakeMessage(TLS_HANDSHAKE_CONTENT_TYPE_KEY_UPDATE, 1) { body ->
            body.put(if (requestPeer) 1 else 0)
        }
    }

    private fun tlsHandshakeMessage(
        handshakeType: Int,
        bodyLength: Int,
        writeBody: (ByteBuffer) -> Unit,
    ): TlsByteBuf {
        checkOutboundMessage(handshakeType, bodyLength)
        return allocator.allocate(TLS_HANDSHAKE_HEADER_LENGTH + bodyLength).tryBufferApply {
            order(ByteOrder.BIG_ENDIAN)
            put(handshakeType.toByte())
            put((bodyLength ushr 16).toByte())
            put((bodyLength ushr 8).toByte())
            put(bodyLength.toByte())
            writeBody(this)
            check(position() == TLS_HANDSHAKE_HEADER_LENGTH + bodyLength) {
                "Handshake body encoder wrote an unexpected number of bytes"
            }
            rewind()
        }
    }

}
