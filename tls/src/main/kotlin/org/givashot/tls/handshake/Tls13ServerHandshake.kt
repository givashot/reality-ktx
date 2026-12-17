package org.givashot.tls.handshake

import org.givashot.tls.ServerProfile
import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.connection.ClientFinishedVerificationFailedException
import org.givashot.tls.crypto.*
import java.nio.ByteBuffer

/**
 * TLS 1.3 server handshake orchestration: negotiation, transcript, and driving the [Tls13KeySchedule] and
 * [Tls13HandshakeCodec] in the right order. It does not decide whether a message is allowed in the current
 * state (state machine), and does not frame or protect records (record layer).
 */
internal class Tls13ServerHandshake(
    private val profile: ServerProfile,
    private val state: HandshakeState = HandshakeState(profile.allocator),
    private val codec: Tls13HandshakeCodec = Tls13HandshakeCodec(profile.allocator),
) {

    val handshakeTrafficSecrets: HandshakeTrafficSecrets
        get() = checkNotNull(state.handshakeTrafficSecrets) { "Handshake secrets are not available yet" }

    val applicationTrafficSecrets: ApplicationTrafficSecrets
        get() = checkNotNull(state.applicationTrafficSecrets) { "Application secrets are not available yet" }

    val hasLegacySessionId: Boolean
        get() = checkNotNull(state.clientHelloLegacySessionId) { "ClientHello has not been received" }.remaining() > 0

    private val pendingMessages = ArrayDeque<HandshakeMessage>()

    /**
     * Returns the next single complete handshake message, or null while more data is needed.
     */
    fun receiveFragment(fragment: ByteBuffer) {
        pendingMessages.addAll(codec.feed(fragment))
    }

    fun nextHandshakeMessage(): HandshakeMessage? {
        return pendingMessages.removeFirstOrNull()
    }

    fun parseClientHello(message: HandshakeMessage): ClientHelloP =
        codec.parseClientHello(message).also {
            state.clientHelloLegacySessionId = it.sessionId.duplicate()
            state.clientHelloX25519PubKey = it.clientX25519PubKey
        }

    /**
     * Cheap negotiation only: no key generation, so a failure can still fall back to the real site.
     */
    fun processClientHello(clientHello: ClientHelloP) {
        state.negotiated = negotiate(clientHello, profile)
        state.transcript.update(clientHello.encodedMessage.buffer)
    }

    /**
     * Generates ServerHello and the encrypted flight, and derives handshake and application secrets.
     */
    fun buildServerFlight(
        encryptedExtensions: EncryptedExtensionsData,
        certificate: CertificateData,
        serverHelloExtensionOrder: List<Int>,
    ): ServerFlight {
        val chSessionId = checkNotNull(state.clientHelloLegacySessionId) { "ClientHello has not been received" }.duplicate()
        val chPubKey = checkNotNull(state.clientHelloX25519PubKey) {
            "ClientHello has not been received or not contains X25519 public key"
        }
        val negotiated = checkNotNull(state.negotiated) { "Parameters have not been negotiated" }
        val cipherSuite = negotiated.cipherSuite
        val transcript = state.transcript

        val (spk, serverHello) = newServerHelloWithNegotiatedParam(chSessionId, negotiated, profile.allocator)
        val sharedSecret = calcSharedSecret(spk, chPubKey)
        val serverHelloBuf = serverHello.use {
            codec.encodeServerHello(serverHello, serverHelloExtensionOrder)
        }
        val encodedHandshakeMessages = ArrayList<TlsByteBuf>(4)
        var allEncodedHandshake: TlsByteBuf? = null
        try {
            transcript.update(serverHelloBuf.buffer)

            val keySchedule = Tls13KeySchedule(cipherSuite)
            keySchedule.deriveEarlySecret()
            keySchedule.deriveHandshakeSecret(sharedSecret)
            val handshakeSecrets = keySchedule.handshakeTrafficSecrets(transcript.hash(cipherSuite))

            encodedHandshakeMessages += codec.encodeEncryptedExtensions(encryptedExtensions)
            transcript.update(encodedHandshakeMessages.last().buffer)
            encodedHandshakeMessages += codec.encodeCertificate(certificate)
            transcript.update(encodedHandshakeMessages.last().buffer)
            encodedHandshakeMessages += codec.encodeCertificateVerify(certificate, transcript.hash(cipherSuite))
            transcript.update(encodedHandshakeMessages.last().buffer)
            encodedHandshakeMessages += codec.encodeFinished(
                keySchedule.finishedVerifyData(
                    handshakeSecrets.serverHandshakeTrafficSecret,
                    transcript.hash(cipherSuite)
                )
            )
            transcript.update(encodedHandshakeMessages.last().buffer)

            val serverFinishedHash = transcript.hash(cipherSuite)
            keySchedule.deriveMasterSecret()

            val totalLength = encodedHandshakeMessages.sumOf { it.buffer.remaining().toLong() }
            allEncodedHandshake = profile.allocator.allocate(totalLength.toInt()).bufferApply {
                encodedHandshakeMessages.removeIf { tlsByteBuf ->
                    tlsByteBuf.use {
                        put(it.buffer)
                    }
                    true
                }
                rewind()
            }
            encodedHandshakeMessages.clear()

            state.keySchedule = keySchedule
            state.handshakeTrafficSecrets = handshakeSecrets
            state.applicationTrafficSecrets = keySchedule.applicationTrafficSecrets(serverFinishedHash)
            state.serverFinishedTranscriptHash = serverFinishedHash

            return ServerFlight(
                serverHello = serverHelloBuf,
                allEncodedHandshake = allEncodedHandshake,
            )
        } catch (e: Exception) {
            serverHelloBuf.close()
            encodedHandshakeMessages.forEach { it.close() }
            allEncodedHandshake?.close()
            throw e
        }
    }

    /**
     * Verifies the client Finished and appends it to the transcript. Throws if it does not verify.
     */
    fun onClientFinished(message: HandshakeMessage) {
        val keySchedule = checkNotNull(state.keySchedule) { "Server flight has not been built" }
        val negotiated = checkNotNull(state.negotiated) { "Parameters have not been negotiated" }
        val verifyData = codec.parseFinished(message, negotiated.cipherSuite.hashLength)
        val verified = keySchedule.verifyFinished(
            handshakeTrafficSecrets.clientHandshakeTrafficSecret,
            checkNotNull(state.serverFinishedTranscriptHash),
            verifyData,
        )
        if (!verified) throw ClientFinishedVerificationFailedException()
        state.transcript.update(message.encodedMessage.buffer)
    }

    fun parseKeyUpdate(message: HandshakeMessage): KeyUpdate = codec.parseKeyUpdate(message)

    fun encodeKeyUpdate(requestPeer: Boolean): TlsByteBuf = codec.encodeKeyUpdate(requestPeer)

    /**
     * Next generation of [current] traffic keys; the record layer decides when to switch to it.
     */
    fun nextTrafficKeys(current: TrafficKeys): TrafficKeys =
        checkNotNull(state.keySchedule) { "Key schedule is not available yet" }.nextTrafficKeys(current)

    fun release() {
        state.release()
        codec.release()
        pendingMessages.removeIf {
            it.close()
            true
        }
    }
}
