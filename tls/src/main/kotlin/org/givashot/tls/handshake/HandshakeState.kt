package org.givashot.tls.handshake

import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.crypto.ApplicationTrafficSecrets
import org.givashot.tls.crypto.HandshakeTrafficSecrets
import org.givashot.tls.crypto.Tls13KeySchedule
import java.nio.ByteBuffer

/**
 * Everything the TLS 1.3 server handshake accumulates. Knows nothing about records or connection lifecycle.
 */
internal class HandshakeState(allocator: TlsByteBufAllocator) {

    var clientHelloLegacySessionId: ByteBuffer? = null
    var clientHelloX25519PubKey: ByteArray? = null
    var negotiated: NegotiatedParameters? = null
    var keySchedule: Tls13KeySchedule? = null
    var handshakeTrafficSecrets: HandshakeTrafficSecrets? = null
    var applicationTrafficSecrets: ApplicationTrafficSecrets? = null
    val transcript = TranscriptHash(allocator)

    /**
     * Transcript hash through the server Finished; used to verify the client Finished.
     */
    var serverFinishedTranscriptHash: ByteArray? = null

    fun release() {
        clientHelloLegacySessionId = null
        clientHelloX25519PubKey = null
        negotiated = null
        keySchedule = null
        handshakeTrafficSecrets = null
        applicationTrafficSecrets = null
        serverFinishedTranscriptHash = null
        transcript.close()
    }
}
