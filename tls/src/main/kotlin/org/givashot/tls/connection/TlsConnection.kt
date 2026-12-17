package org.givashot.tls.connection

import org.givashot.tls.ServerProfile
import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.constant.*
import org.givashot.tls.ext.skip
import org.givashot.tls.handshake.Tls13ServerHandshake
import org.givashot.tls.record.TlsRecordEvent
import org.givashot.tls.record.TlsRecordLayer
import org.givashot.tls.state.*
import java.nio.ByteBuffer
import java.security.GeneralSecurityException

/**
 * Coordinates the state machine, record layer and handshake. Owns no TLS state of its own:
 * lifecycle and KeyUpdate decisions live in TlsStateMachine, protection in TlsRecordLayer, secrets in Tls13ServerHandshake.
 *
 * The public surface only depends on [java.nio.ByteBuffer] and the [org.givashot.tls.buffer.TlsByteBufAllocator] SPI,
 * never on a specific network framework's buffer type (for example Netty's `ByteBuf`); a caller that wants pooled or
 * direct memory plugs an allocator into [create].
 */
class TlsConnection internal constructor(
    private val profile: ServerProfile,
    private val stateMachine: TlsStateMachine,
    private val recordLayer: TlsRecordLayer,
    private val handshake: Tls13ServerHandshake,
) {

    val state: TlsState get() = stateMachine.currentState()

    /**
     * Buffers inbound bytes without decrypting them; read the results with [nextEvent]. Does not consume [bytes]'s position.
     */
    fun feed(bytes: ByteBuffer) {
        stateMachine.throwIfClosed("receive data from client")
        recordLayer.feed(bytes)
    }

    /**
     * Decrypts and handles the next buffered record only, so the caller can stop reading TLS between two records.
     * Handling a record (Finished, KeyUpdate) may switch the read keys for the following one.
     * Records that produce no event, such as ChangeCipherSpec, are skipped.
     *
     * After a [TlsClientEvent.ClientError] or [TlsClientEvent.ClientAlert] the caller must stop reading.
     * Any [TlsByteBuf] carried by the returned event (application data, or a reply alert) must be closed by the caller.
     *
     * @return the next client event, or null when no complete record is buffered
     */
    fun nextEvent(): TlsClientEvent? {
        stateMachine.throwIfClosed("receive data from client")
        while (true) {
            val clientEvent = try {
                val recordEvent = recordLayer.readNext() ?: return null
                handleRecord(recordEvent)
            } catch (e: Exception) {
                val peerException = e.toPeerException()
                TlsClientEvent.ClientError(
                    peerException,
                    encodeAlert(TLS_ALERT_LEVEL_FATAL, peerException.replyAlert.code)
                )
            }
            if (clientEvent != null) {
                return clientEvent
            }
        }
    }

    /**
     * Takes the inbound bytes that were fed but not yet decrypted, in their original order, so a caller that leaves
     * TLS can pass them on as they are. Only valid once the connection is established. The caller must close the result.
     */
    fun drainUndecryptedInbound(): TlsByteBuf {
        check(state == TlsState.Established) { "Cannot leave TLS in state $state" }
        return recordLayer.drainUndecryptedInbound()
    }

    private fun handleRecord(tlsRecordEvent: TlsRecordEvent): TlsClientEvent? {
        return when (val tlsDecision = stateMachine.accept(tlsRecordEvent)) {
            // CCS or empty application data, just ignore
            TlsDecision.Ignore -> null

            is TlsDecision.Reject -> {
                (tlsRecordEvent as? TlsRecordEvent.Content)?.close()
                TlsClientEvent.ClientError(
                    tlsDecision.exception,
                    encodeAlert(TLS_ALERT_LEVEL_FATAL, tlsDecision.exception.replyAlert.code)
                )
            }

            is TlsDecision.HandshakeFragment -> {
                (tlsRecordEvent as TlsRecordEvent.Content).use {
                    handleHandshakeFragment(it.payload.buffer)
                }
            }

            is TlsDecision.ApplicationData -> {
                TlsClientEvent.ClientApplicationData((tlsRecordEvent as TlsRecordEvent.Content).payload)
            }

            is TlsDecision.ClientAlert -> {
                (tlsRecordEvent as TlsRecordEvent.Content).use { content ->
                    val payload = content.payload.buffer
                    val size = payload.remaining()
                    if (size != 2) {
                        throw DecodeErrorException("Malformed alert of length $size")
                    }
                    payload.skip(1)
                    when (val alertCode = payload.get().toInt() and 0xFF) {
                        TlsAlert.CLOSE_NOTIFY.code -> TlsClientEvent.ClientAlert(
                            alertCode,
                            encodeAlert(TLS_ALERT_LEVEL_WARNING, TlsAlert.CLOSE_NOTIFY.code)
                        )

                        else -> TlsClientEvent.ClientAlert(alertCode)
                    }
                }

            }
        }
    }

    /**
     * execute tls command
     *
     * @param command you wanna execute
     * @return the tls records you should reply to peer; the caller must close each one once written
     */
    fun execute(command: TlsCommand): List<TlsByteBuf> {
        stateMachine.throwIfClosed("execute command ${command::class.simpleName}")
        return when (command) {
            is TlsCommand.SendServerFlight -> sendServerFlight(command)
            is TlsCommand.SendApplicationData -> sendApplicationData(command)
            is TlsCommand.SendKeyUpdate -> sendKeyUpdate(command)
            TlsCommand.Close -> {
                listOf(encodeAlert(TLS_ALERT_LEVEL_WARNING, TlsAlert.CLOSE_NOTIFY.code))
            }
        }
    }

    fun close(error: Throwable? = null) {
        stateMachine.close(error)
        recordLayer.release()
        handshake.release()
    }

    private fun sendServerFlight(command: TlsCommand.SendServerFlight): List<TlsByteBuf> {
        if (state != TlsState.ProcessingClientHello) {
            throw TlsUsageInvalidStateException(
                "SendServerFlight",
                state.toString(),
                encodeAlert(TLS_ALERT_LEVEL_FATAL, TlsAlert.INTERNAL_ERROR.code)
            )
        }
        if (command.certificate.certificateChain.isEmpty()) {
            throw TlsUsageInvalidArgumentException(
                "Server certificate chain is empty",
                encodeAlert(TLS_ALERT_LEVEL_FATAL, TlsAlert.INTERNAL_ERROR.code)
            )
        }
        val flight = handshake.buildServerFlight(
            command.encryptedExtensions,
            command.certificate,
            command.serverHelloExtensionOrder,
        )
        val replyTlsRecords = ArrayList<TlsByteBuf>()
        try {
            replyTlsRecords += recordLayer.encode(TLS_CONTENT_TYPE_HANDSHAKE, flight.serverHello.buffer)
            if (handshake.hasLegacySessionId) {
                val ccsRecord = profile.allocator.allocate(1).bufferUse {
                    put(1)
                    rewind()
                    recordLayer.encode(TLS_CONTENT_TYPE_CCS, this)
                }
                replyTlsRecords += ccsRecord
            }
            val handshakeTrafficSecrets = handshake.handshakeTrafficSecrets
            recordLayer.installWriteProtection(handshakeTrafficSecrets.serverTrafficKeys())
            recordLayer.installReadProtection(handshakeTrafficSecrets.clientTrafficKeys())
            replyTlsRecords.addAll(
                recordLayer.encode(
                    TLS_CONTENT_TYPE_HANDSHAKE,
                    flight.allEncodedHandshake.buffer,
                    command.payloadLengths,
                )
            )
            stateMachine.transitionTo(TlsState.AwaitClientFinished)
            return replyTlsRecords
        } catch (e: Exception) {
            replyTlsRecords.forEach { it.close() }
            throw e
        } finally {
            flight.close()
        }
    }

    private fun sendApplicationData(command: TlsCommand.SendApplicationData): List<TlsByteBuf> {
        if (state != TlsState.Established) {
            throw TlsUsageInvalidStateException(
                "SendApplicationData",
                state.toString(),
                encodeAlert(TLS_ALERT_LEVEL_FATAL, TlsAlert.INTERNAL_ERROR.code)
            )
        }
        return if (command.payloadLengths != null) {
            recordLayer.encode(TLS_CONTENT_TYPE_APPLICATION_DATA, command.data, command.payloadLengths)
        } else {
            recordLayer.encodeFragmented(TLS_CONTENT_TYPE_APPLICATION_DATA, command.data)
        }
    }

    private fun sendKeyUpdate(command: TlsCommand.SendKeyUpdate): List<TlsByteBuf> {
        if (!stateMachine.canSendKeyUpdate(command.requestPeer)) {
            throw TlsUsageInvalidStateException(
                "SendKeyUpdate",
                state.toString(),
                encodeAlert(TLS_ALERT_LEVEL_FATAL, TlsAlert.INTERNAL_ERROR.code)
            )
        }
        // The KeyUpdate itself is protected by the old write keys; only afterwards do the new ones take over.
        val keyUpdateTlsRecord = handshake.encodeKeyUpdate(command.requestPeer).bufferUse {
            listOf(recordLayer.encode(TLS_CONTENT_TYPE_HANDSHAKE, this))
        }
        recordLayer.updateWriteKeys(handshake.nextTrafficKeys(recordLayer.writeKeys))
        stateMachine.onKeyUpdateSent(command.requestPeer)
        return keyUpdateTlsRecord
    }

    private fun handleHandshakeFragment(
        payload: ByteBuffer,
    ): TlsClientEvent? {
        handshake.receiveFragment(payload)
        val handshakeMessage = handshake.nextHandshakeMessage() ?: return null
        return when (state) {
            TlsState.AwaitClientHello -> {
                try {
                    stateMachine.requireHandshakeType(handshakeMessage.type)
                    val clientHello = handshake.parseClientHello(handshakeMessage)
                    stateMachine.transitionTo(TlsState.ProcessingClientHello)
                    handshake.processClientHello(clientHello)
                    TlsClientEvent.ClientHello(clientHello)
                } catch (e: Exception) {
                    // happen before client hello parsed
                    // release the handshake message directly
                    handshakeMessage.close()
                    throw e
                }
            }

            TlsState.AwaitClientFinished -> {
                handshakeMessage.use { handshakeMessage ->
                    stateMachine.requireHandshakeType(handshakeMessage.type)
                    handshake.onClientFinished(handshakeMessage)
                    val applicationTrafficSecrets = handshake.applicationTrafficSecrets
                    recordLayer.installReadProtection(applicationTrafficSecrets.clientTrafficKeys())
                    recordLayer.installWriteProtection(applicationTrafficSecrets.serverTrafficKeys())
                    stateMachine.transitionTo(TlsState.Established)
                    TlsClientEvent.ClientFinished
                }
            }

            TlsState.Established -> {
                handshakeMessage.use { handshakeMessage ->
                    stateMachine.requireHandshakeType(handshakeMessage.type)
                    val keyUpdate = handshake.parseKeyUpdate(handshakeMessage)
                    val action = stateMachine.onKeyUpdateReceived(keyUpdate.updateRequested)
                    recordLayer.updateReadKeys(handshake.nextTrafficKeys(recordLayer.readKeys))
                    when (action) {
                        KeyUpdateAction.Reply -> {
                            val reply = handshake.encodeKeyUpdate(false).bufferUse {
                                recordLayer.encode(TLS_CONTENT_TYPE_HANDSHAKE, this)
                            }
                            recordLayer.updateWriteKeys(handshake.nextTrafficKeys(recordLayer.writeKeys))
                            TlsClientEvent.ClientKeyUpdate(reply)
                        }

                        KeyUpdateAction.None -> TlsClientEvent.ClientKeyUpdate()
                    }
                }
            }

            else -> throw IllegalStateException("Handshake fragment accepted in state $state")
        }
    }

    private fun encodeAlert(level: Int, description: Int): TlsByteBuf {
        return profile.allocator.allocate(2).bufferUse {
            put(level.toByte())
            put(description.toByte())
            rewind()
            recordLayer.encode(TLS_CONTENT_TYPE_ALERT, this)
        }
    }

    private fun Exception.toPeerException(): TlsPeerProtocolException {
        return when (val ex = this@toPeerException) {
            is TlsPeerProtocolException -> ex
            is IllegalArgumentException, is IllegalStateException, is GeneralSecurityException ->
                UnexpectMessageException(ex.message.toString())

            else -> throw ex
        }
    }

    companion object {
        fun create(profile: ServerProfile): TlsConnection =
            TlsConnection(
                profile = profile,
                stateMachine = TlsStateMachine(),
                recordLayer = TlsRecordLayer(profile.allocator),
                handshake = Tls13ServerHandshake(profile),
            )
    }
}
