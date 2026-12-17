package org.givashot.tls.connection

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.handshake.ClientHelloP

sealed interface TlsClientEvent {

    data class ClientHello(val data: ClientHelloP) : TlsClientEvent, AutoCloseable {
        override fun close() = data.close()
    }

    data object ClientFinished : TlsClientEvent

    /**
     * Decrypted application data; the caller takes ownership of [decryptedPayload] and must close it once done.
     */
    data class ClientApplicationData(val decryptedPayload: TlsByteBuf) : TlsClientEvent

    /**
     * [reply], when present, must be closed by the caller once written (or discarded).
     */
    data class ClientAlert(val alertCode: Int, val reply: TlsByteBuf? = null) : TlsClientEvent

    data class ClientKeyUpdate(val reply: TlsByteBuf? = null) : TlsClientEvent

    /**
     * Protocol errors may still carry a fatal alert that must be written before closing the transport.
     */
    data class ClientError(
        val peerProtocolException: TlsPeerProtocolException,
        val reply: TlsByteBuf,
    ) : TlsClientEvent

}
