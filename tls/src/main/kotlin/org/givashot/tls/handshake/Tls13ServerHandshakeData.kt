package org.givashot.tls.handshake

import org.givashot.tls.buffer.TlsByteBuf
import java.security.PrivateKey

data class EncryptedExtensionsData(
    val extensions: Map<Int, TlsByteBuf> = emptyMap(),
) : AutoCloseable {
    override fun close() {
        extensions.values.forEach { it.close() }
    }
}

data class CertificateData(
    val certificateChain: List<TlsByteBuf>,
    val privateKey: PrivateKey,
    val signatureScheme: Int,
    val jcaSignatureAlgorithm: String,
) : AutoCloseable {
    override fun close() {
        certificateChain.forEach { it.close() }
    }
}

class ServerFlight(
    val serverHello: TlsByteBuf,
    /**
     * all encoded handshake messages exclude server hello
     */
    val allEncodedHandshake: TlsByteBuf,
) : AutoCloseable {
    override fun close() {
        serverHello.close()
        allEncodedHandshake.close()
    }
}