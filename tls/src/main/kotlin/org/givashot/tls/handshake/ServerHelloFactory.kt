package org.givashot.tls.handshake

import org.givashot.tls.ServerProfile
import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.connection.NegotiationFailedException
import org.givashot.tls.constant.TLS_HANDSHAKE_EXTENSION_KEY_SHARE_KEY
import org.givashot.tls.constant.TLS_HANDSHAKE_EXTENSION_SUPPORTED_VERSIONS_KEY
import org.givashot.tls.constant.TLS_VERSION_1_2
import org.givashot.tls.crypto.CipherSuite
import org.givashot.tls.crypto.deriveX25519PublicKey
import org.givashot.tls.crypto.generateX25519PrivateKey
import org.givashot.tls.crypto.globalSecureRandom
import org.givashot.tls.ext.writeUint16
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Cheap, crypto-free negotiation. Failure means the ClientHello is not for us.
 */
internal fun negotiate(clientHello: ClientHelloP, profile: ServerProfile): NegotiatedParameters {
    if (!clientHello.supportsTls13) {
        throw NegotiationFailedException("Client does not support TLS 1.3")
    }
    val clientSuites = clientHello.cipherSuites
    val cipherSuiteId = when (profile.cipherSelection) {
        ServerProfile.CipherSelectionMode.CLIENT_PREFERENCE ->
            clientSuites.firstOrNull { it in profile.cipherSuites }

        ServerProfile.CipherSelectionMode.SERVER_PREFERENCE ->
            profile.cipherSuites.firstOrNull { it in clientSuites }
    } ?: throw NegotiationFailedException("No mutually supported TLS 1.3 cipher suite")
    if (clientHello.clientX25519PubKey == null) {
        throw NegotiationFailedException("Client X25519 key share is missing")
    }
    return NegotiatedParameters(cipherSuite = CipherSuite.fromId(cipherSuiteId))
}

/**
 * Creates a new server hello with negotiated param
 *
 * @return a pair where first is server x25519 private key, second is ServerHello
 */
internal fun newServerHelloWithNegotiatedParam(
    chSessionId: ByteBuffer,
    negotiatedParameters: NegotiatedParameters,
    allocator: TlsByteBufAllocator
): Pair<ByteArray, ServerHello> {
    val serverPrivate = generateX25519PrivateKey()
    val serverPublicKey = serverPrivate.deriveX25519PublicKey()

    val keyShareLength = 4 + serverPublicKey.size
    val keyShareExt = allocator.allocate(keyShareLength).bufferApply {
        order(ByteOrder.BIG_ENDIAN)
        writeUint16(negotiatedParameters.namedGroup)
        writeUint16(serverPublicKey.size)
        put(serverPublicKey)
        rewind()
    }

    val supportedVersionsExt = allocator.allocate(2).bufferApply {
        order(ByteOrder.BIG_ENDIAN)
        writeUint16(negotiatedParameters.version)
        rewind()
    }

    val serverExtensions = LinkedHashMap<Int, TlsByteBuf>().apply {
        put(TLS_HANDSHAKE_EXTENSION_KEY_SHARE_KEY, keyShareExt)
        put(TLS_HANDSHAKE_EXTENSION_SUPPORTED_VERSIONS_KEY, supportedVersionsExt)
    }

    return serverPrivate to ServerHello(
        legacyVersion = TLS_VERSION_1_2,
        random = random32Bytes(allocator),
        sessionId = chSessionId,
        cipherSuite = negotiatedParameters.cipherSuite.id,
        extensions = serverExtensions,
    )
}

private fun random32Bytes(allocator: TlsByteBufAllocator): TlsByteBuf {
    return allocator.allocate(32).bufferApply {
        order(ByteOrder.BIG_ENDIAN)
        val secureRandom = globalSecureRandom
        fun writeRandomBytes() {
            var remaining = remaining()
            while (remaining >= 8) {
                putLong(secureRandom.nextLong())
                remaining -= 8
            }
            if (remaining >= 4) {
                putInt(secureRandom.nextInt())
                remaining -= 4
            }
            if (remaining >= 2) {
                putShort(secureRandom.nextInt().toShort())
                remaining -= 2
            }
            if (remaining == 1) {
                put(secureRandom.nextInt().toByte())
            }
        }
        writeRandomBytes()
        rewind()
    }
}