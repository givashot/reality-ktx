package org.givashot.tls.connection

import org.givashot.tls.handshake.CertificateData
import org.givashot.tls.handshake.EncryptedExtensionsData
import java.nio.ByteBuffer

sealed interface TlsCommand {
    /**
     * Complete the handshake with ServerHello and the encrypted server flight. Null recordLengths means the profile default.
     */
    data class SendServerFlight(
        val encryptedExtensions: EncryptedExtensionsData,
        val certificate: CertificateData,
        val payloadLengths: List<Int>,
        val serverHelloExtensionOrder: List<Int>,
    ) : TlsCommand, AutoCloseable {
        override fun close() {
            encryptedExtensions.close()
            certificate.close()
        }
    }

    /**
     * [data] is only read, never closed: the caller keeps ownership and its lifecycle.
     */
    data class SendApplicationData(
        val data: ByteBuffer,
        val payloadLengths: List<Int>? = null,
    ) : TlsCommand

    /**
     * Sends a KeyUpdate under the current write keys, then rotates them.
     */
    data class SendKeyUpdate(val requestPeer: Boolean = false) : TlsCommand

    data object Close : TlsCommand
}
