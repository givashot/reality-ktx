package org.givashot.tunnel.vless.vision

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.connection.DecodeErrorException
import org.givashot.tls.constant.*
import org.givashot.tls.crypto.globalSecureRandom
import org.givashot.tls.ext.zeroPadding
import org.givashot.tls.handshake.HandshakeMessage
import org.givashot.tls.handshake.HandshakeMessageDecoder
import org.givashot.tls.handshake.parseServerHello
import org.givashot.tls.record.TlsRecord
import org.givashot.tls.record.TlsRecordDecoder
import org.givashot.tunnel.vless.const.*
import java.nio.ByteBuffer

class VisionServerEncoder(
    uuid: TlsByteBuf,
    private val allocator: TlsByteBufAllocator,
    private val policy: VisionPaddingPolicy = VisionPaddingPolicy.DEFAULT,
) {

    private var pendingUuid: TlsByteBuf? = uuid

    var encoding = true

    private var tlsRecordDecoder: TlsRecordDecoder? = TlsRecordDecoder(allocator)

    private var handshakeMessageDecoder: HandshakeMessageDecoder? = HandshakeMessageDecoder(allocator)

    private var tlsConnection: Boolean? = null

    private var paddingCount = 0

    /**
     * Support Direct relay, true when client and dest over tls 1.3 and not with TLS_AES_128_CCM_8_SHA256 cipher suite
     */
    var supportDirectRelay: Boolean? = null

    private var detectedCCS = false

    fun encode(input: ByteBuffer): TlsByteBuf {
        check(encoding) { "when encode end or direct relay, cannot encode anymore" }
        if (tlsConnection == false) {
            return paddingWhenNonTls13(input)
        }
        val tlsRecordDecoder = tlsRecordDecoder!!
        val handshakeMessageDecoder = handshakeMessageDecoder!!
        var tlsRecords: List<TlsRecord>? = null
        var handshakeMessages: List<HandshakeMessage>? = null
        val command = try {
            var command = VISION_COMMAND_PADDING_CONTINUE
            tlsRecords = tlsRecordDecoder.feed(input)
            if (tlsRecords.isNotEmpty()) {
                tlsConnection = true
                handshakeMessages = arrayListOf()
                tlsRecords.forEach { tlsRecord ->
                    tlsRecord.use { tlsRecord ->
                        if (tlsRecord.contentType == TLS_CONTENT_TYPE_HANDSHAKE) {
                            handshakeMessages.addAll(handshakeMessageDecoder.feed(tlsRecord.payload))
                        }
                        if (tlsRecord.contentType == TLS_CONTENT_TYPE_CCS) {
                            detectedCCS = true
                        }
                    }
                }
                if (handshakeMessages.isNotEmpty()) {
                    handshakeMessages.firstOrNull { it.type == TLS_HANDSHAKE_CONTENT_TYPE_SERVER_HELLO }?.let {
                        if (supportDirectRelay == null) {
                            supportDirectRelay = it.supportDirectRelay()
                        }
                    }
                }
                paddingCount += tlsRecords.size
                val tls13CipherTextPhase = supportDirectRelay == true && detectedCCS
                if ((tls13CipherTextPhase || paddingCount >= VISION_MAX_PADDING_COUNT_OVER_TLS_SERVER_SIDE)
                    && tlsRecordDecoder.bufferSize() == 0
                ) {
                    // when tls13CipherTextPhase or paddingCount reached the max, and reached the boundary of tls record
                    // we do not padding anymore in the next frame
                    // in tls13CipherTextPhase case, means we're only padding the frame(contains server hello, ccs)
                    // the next frame normally are 0x17 tls record, and we do not padding
                    // most server response one tls record with a server flight(EE + CR + Certificate + CV + FINISHED) after server hello
                    // the server flight tls record are no observable length fingerprinter, so we do not padding
                    command = if (supportDirectRelay == true) {
                        VISION_COMMAND_PADDING_DIRECT
                    } else {
                        VISION_COMMAND_PADDING_END
                    }
                    tlsRecordDecoder.release()
                    handshakeMessageDecoder.release()
                    this@VisionServerEncoder.tlsRecordDecoder = null
                    this@VisionServerEncoder.handshakeMessageDecoder = null
                    encoding = false
                }
            }
            command
        } catch (_: Exception) {
            // not a tls input
            tlsConnection = false
            return paddingWhenNonTls13(input)
        } finally {
            tlsRecords?.forEach { it.close() }
            handshakeMessages?.forEach { it.close() }
        }
        return frame(input, command, true)
    }

    fun release() {
        pendingUuid?.close()
        tlsRecordDecoder?.release()
        handshakeMessageDecoder?.release()
    }

    private fun paddingWhenNonTls13(input: ByteBuffer): TlsByteBuf {
        paddingCount++
        var command = VISION_COMMAND_PADDING_CONTINUE
        if (paddingCount == VISION_MAX_PADDING_COUNT_NON_TLS_SERVER_SIDE) {
            command = VISION_COMMAND_PADDING_END
            encoding = false
        }
        return frame(input, command, false)
    }

    private fun HandshakeMessage.supportDirectRelay(): Boolean {
        return try {
            parseServerHello().let { serverHello ->
                serverHello.cipherSuite != TLS_AES_128_CCM_8_SHA256
                        && serverHello.cipherSuite in TLS13_CIPHER_SUITES
                        && serverHello.isTls13
            }
        } catch (_: DecodeErrorException) {
            false
        }
    }

    private fun frame(input: ByteBuffer, command: Int, longPadding: Boolean): TlsByteBuf {
        val inputLength = input.remaining()
        val paddingLength = policy.paddingLength(inputLength, longPadding, globalSecureRandom)
        val uuid = pendingUuid?.buffer
        val uuidLength = uuid?.remaining() ?: 0
        val frameLength = uuidLength + VISION_FRAME_HEADER_LENGTH + inputLength + paddingLength
        return allocator.allocate(frameLength).bufferApply {
            uuid?.let {
                put(it)
            }
            put(command.toByte())
            put((inputLength ushr 8).toByte())
            put(inputLength.toByte())
            put((paddingLength ushr 8).toByte())
            put(paddingLength.toByte())
            put(input)
            put(zeroPadding(paddingLength))
            rewind()
            pendingUuid?.close()
            pendingUuid = null
        }
    }

}