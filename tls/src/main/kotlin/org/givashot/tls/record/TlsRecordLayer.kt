package org.givashot.tls.record

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.connection.BadRecordMacException
import org.givashot.tls.connection.UnexpectMessageException
import org.givashot.tls.connection.UnexpectedContentTypeException
import org.givashot.tls.connection.UnexpectedRecordException
import org.givashot.tls.constant.*
import org.givashot.tls.crypto.CipherSuite
import org.givashot.tls.crypto.TrafficKeys
import org.givashot.tls.crypto.tlsCipher
import org.givashot.tls.ext.EMPTY_BUFFER
import org.givashot.tls.ext.read2Slice
import org.givashot.tls.ext.zeroPadding
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.util.*
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * TLS record framing, protection, and the per-direction keys and sequence numbers in [RecordState]. Knows nothing
 * about handshake phases, and neither interprets KeyUpdate nor derives keys.
 *
 * Buffers it allocates (record reassembly, decrypted/encrypted records) come from [allocator], which defaults to
 * JVM heap memory but can be backed by a pooled/direct allocator (for example Netty's) without this class ever
 * referencing that framework's types.
 */
internal class TlsRecordLayer(
    private val allocator: TlsByteBufAllocator,
) {

    companion object {
    }

    private val state: RecordState = RecordState()
    private val decoder = TlsRecordDecoder(allocator)
    private val pendingRecords = ArrayDeque<TlsRecord>()
    private var consecutiveEmptyRecords = 0

    /**
     * Buffers inbound bytes and frames them into records. Nothing is decrypted until [readNext]. Does not consume [bytes]'s position.
     */
    fun feed(bytes: ByteBuffer) {
        if (!bytes.hasRemaining()) return
        pendingRecords.addAll(decoder.feed(bytes))
    }

    /**
     * Decrypts and returns the next buffered record, or null when none is complete. One record at a time, so the
     * caller can switch read keys (Finished, KeyUpdate) before the following record is decrypted. The returned
     * event owns its payload buffer; the caller must close it (directly, or by closing the [TlsRecordEvent.Content]).
     */
    fun readNext(): TlsRecordEvent? {
        val tlsRecord = pendingRecords.pollFirst() ?: return null
        if (tlsRecord.contentType == TLS_CONTENT_TYPE_CCS) {
            val payload = tlsRecord.payload
            val malformed = payload.remaining() != 1 || payload.get() != 1.toByte()
            tlsRecord.close()
            if (malformed) throw UnexpectMessageException("malformed ChangeCipherSpec")
            countEmptyRecord()
            return TlsRecordEvent.CompatibilityCcs
        }

        val contentType: Int
        val payload: TlsByteBuf
        when (val readProtection = state.readProtection) {
            ReadProtection.Plaintext -> {
                contentType = tlsRecord.contentType
                payload = tlsRecord.encodedRecord.transferSlice(
                    TLS_RECORD_HEADER_LENGTH,
                    tlsRecord.payloadLength
                )
            }

            is ReadProtection.Encrypted -> {
                tlsRecord.use {
                    if (tlsRecord.contentType != TLS_CONTENT_TYPE_APPLICATION_DATA) {
                        throw UnexpectedContentTypeException(
                            TLS_CONTENT_TYPE_APPLICATION_DATA,
                            tlsRecord.contentType,
                            "protected record"
                        )
                    }
                    val keys = readProtection.keys
                    val decrypted = try {
                        tlsRecord.decodeCiphertextRecord(
                            keys.key,
                            keys.iv,
                            readProtection.sequenceNumber,
                            keys.cipherSuite
                        )
                    } catch (_: GeneralSecurityException) {
                        throw BadRecordMacException()
                    }
                    readProtection.sequenceNumber = checkedSequenceAfter(readProtection.sequenceNumber, 1)
                    contentType = decrypted.first
                    payload = decrypted.second
                }
            }
        }

        if (!payload.buffer.hasRemaining()) {
            payload.close()
            countEmptyRecord()
            return TlsRecordEvent.Empty(contentType)
        }
        consecutiveEmptyRecords = 0
        return TlsRecordEvent.Content(contentType, payload)
    }

    /**
     * Returns the inbound bytes that were fed but not decrypted, in their original order: the framed records still
     * waiting in [pendingRecords] first, then the incomplete record held by the decoder. Leaves the layer empty.
     */
    fun drainUndecryptedInbound(): TlsByteBuf {
        val pendingRecords = ArrayList(pendingRecords)
        val tail = decoder.drainBuffered()
        val totalLength = pendingRecords.sumOf { it.encodedRecord.buffer.remaining() } + tail.buffer.remaining()
        val merged = allocator.allocate(totalLength).bufferApply {
            pendingRecords.forEach { record ->
                val buf = record.encodedRecord.buffer
                if (buf.hasRemaining()) {
                    put(buf)
                }
            }
            if (tail.buffer.hasRemaining()) {
                put(tail.buffer)
            }
            rewind()
        }
        pendingRecords.forEach { it.close() }
        tail.close()
        this@TlsRecordLayer.pendingRecords.clear()
        return merged
    }

    fun release() {
        pendingRecords.forEach { it.close() }
        pendingRecords.clear()
        decoder.release()
        state.readProtection = ReadProtection.Plaintext
        state.writeProtection = WriteProtection.Plaintext
        consecutiveEmptyRecords = 0
    }

    fun installReadProtection(keys: TrafficKeys) {
        state.readProtection = ReadProtection.Encrypted(keys)
    }

    fun installWriteProtection(keys: TrafficKeys) {
        state.writeProtection = WriteProtection.Encrypted(keys)
    }

    /**
     * Current read keys; the caller derives the next generation and hands it back via [updateReadKeys].
     */
    val readKeys: TrafficKeys
        get() = (state.readProtection as? ReadProtection.Encrypted)?.keys
            ?: throw IllegalStateException("Read protection is not installed")

    val writeKeys: TrafficKeys
        get() = (state.writeProtection as? WriteProtection.Encrypted)?.keys
            ?: throw IllegalStateException("Write protection is not installed")

    /**
     * Switches to already derived keys; the read sequence number restarts at zero.
     */
    fun updateReadKeys(next: TrafficKeys) {
        check(state.readProtection is ReadProtection.Encrypted) { "Read protection is not installed" }
        state.readProtection = ReadProtection.Encrypted(next)
    }

    /**
     * Switches to already derived keys; the write sequence number restarts at zero.
     */
    fun updateWriteKeys(next: TrafficKeys) {
        check(state.writeProtection is WriteProtection.Encrypted) { "Write protection is not installed" }
        state.writeProtection = WriteProtection.Encrypted(next)
    }

    fun encode(contentType: Int, payload: ByteBuffer, paddingLength: Int = 0): TlsByteBuf {
        return when (val writeProtection = state.writeProtection) {
            WriteProtection.Plaintext -> {
                if (paddingLength > 0) {
                    throw IllegalArgumentException("paddingLength cannot working in plaintext phase")
                }
                encodePlaintextTlsRecord(contentType, payload)
            }

            is WriteProtection.Encrypted -> {
                val keys = writeProtection.keys
                val record = encodeCiphertextTlsRecord(
                    contentType,
                    payload,
                    keys.key,
                    keys.iv,
                    writeProtection.sequenceNumber,
                    keys.cipherSuite,
                    paddingLength
                )
                writeProtection.sequenceNumber = checkedSequenceAfter(writeProtection.sequenceNumber, 1)
                record
            }
        }
    }

    fun encode(contentType: Int, payload: ByteBuffer, payloadLengths: List<Int>): List<TlsByteBuf> {
        return when (val protection = state.writeProtection) {
            WriteProtection.Plaintext -> {
                throw IllegalArgumentException("payloadLengths cannot working in plaintext phase")
            }

            is WriteProtection.Encrypted -> {
                require(payloadLengths.isNotEmpty())
                val records = encodeCiphertextTlsRecords(contentType, payload, protection, payloadLengths)
                protection.sequenceNumber = checkedSequenceAfter(protection.sequenceNumber, records.size)
                records
            }
        }
    }

    /**
     * Splits [payload] into records of at most [TLS_MAX_PLAINTEXT_FRAGMENT_LENGTH] bytes, each protected on its own.
     */
    fun encodeFragmented(contentType: Int, payload: ByteBuffer): List<TlsByteBuf> {
        if (payload.remaining() <= TLS_MAX_PLAINTEXT_FRAGMENT_LENGTH) {
            return listOf(encode(contentType, payload))
        }
        val records = ArrayList<TlsByteBuf>()
        try {
            while (payload.hasRemaining()) {
                val chunkLength = minOf(TLS_MAX_PLAINTEXT_FRAGMENT_LENGTH, payload.remaining())
                val chunk = payload.read2Slice(chunkLength)
                records += encode(contentType, chunk)
            }
        } catch (e: Exception) {
            records.forEach { it.close() }
            throw e
        }
        return records
    }

    /**
     * Decode ciphertext record on the receiver [TlsRecord]
     *
     * @return the pair where first is inner content type, second is plaintext payload
     */
    private fun TlsRecord.decodeCiphertextRecord(
        writeKey: ByteArray,
        writeIv: ByteArray,
        sequenceNumber: Long,
        cipherSuite: CipherSuite,
    ): Pair<Int, TlsByteBuf> {
        checkInboundRecordBeforeDecode()
        val nonce = xorNonce(writeIv, sequenceNumber)
        val cipher = tlsAeadCipher(Cipher.DECRYPT_MODE, writeKey, nonce, cipherSuite)
        cipher.updateAAD(header)

        val ciphertext = payload
        val innerLength = ciphertext.remaining() - TLS_AEAD_TAG_LENGTH
        val decryptedPayload = allocator.allocate(innerLength)
        return decryptedPayload.tryBufferLet {
            cipher.doFinal(ciphertext, this@tryBufferLet)
            rewind()

            var contentEnd = innerLength - 1
            while (contentEnd >= 0 && get(contentEnd).toInt() == 0) {
                contentEnd--
            }
            // RFC 8446 section 5.4: an all-zero inner plaintext or an unknown inner type is unexpected_message.
            if (contentEnd < 0) throw UnexpectedRecordException(0, "protected record")
            val contentType = get(contentEnd).toInt() and 0xFF
            checkInboundRecordAfterDecode(contentType)
            position(0)
            limit(contentEnd)
            contentType to decryptedPayload
        }
    }

    private fun encodePlaintextTlsRecord(contentType: Int, payload: ByteBuffer): TlsByteBuf {
        val payloadLength = payload.remaining()
        checkOutboundPlaintextRecord(contentType, payloadLength)
        return allocator.allocate(TLS_RECORD_HEADER_LENGTH + payloadLength).bufferApply {
            putTlsRecordHeader(contentType, payloadLength)
            if (payloadLength > 0) {
                put(payload)
            }
            rewind()
        }
    }

    private fun encodeCiphertextTlsRecords(
        contentType: Int,
        plaintext: ByteBuffer,
        protection: WriteProtection.Encrypted,
        payloadLengths: List<Int>,
    ): List<TlsByteBuf> {
        val keys = protection.keys
        val capacities = payloadLengths.map { targetLength ->
            require(targetLength in (TLS_AEAD_TAG_LENGTH + 1)..TLS_MAX_PAYLOAD_SIZE_CIPHERTEXT_PHASE) {
                "Invalid encrypted TLS record payload length: $targetLength"
            }
            targetLength - TLS_AEAD_TAG_LENGTH - 1
        }
        val plaintextLength = plaintext.remaining()
        require(capacities.sumOf { it.toLong() } >= plaintextLength.toLong()) {
            "TLS record profile cannot contain the plaintext"
        }

        val records = ArrayList<TlsByteBuf>(payloadLengths.size)
        try {
            var produced = 0
            capacities.forEachIndexed { index, capacity ->
                val plainLength = minOf(capacity, plaintextLength - produced)
                val chunk = plaintext.read2Slice(plainLength)
                records += encodeCiphertextTlsRecord(
                    contentType = contentType,
                    plaintext = chunk,
                    writeKey = keys.key,
                    writeIv = keys.iv,
                    sequenceNumber = checkedSequenceAfter(protection.sequenceNumber, index),
                    cipherSuite = keys.cipherSuite,
                    paddingLength = capacity - plainLength,
                )
                produced += plainLength
            }
            check(produced == plaintextLength)
        } catch (e: Exception) {
            records.forEach { it.close() }
            throw e
        }
        return records
    }

    private fun encodeCiphertextTlsRecord(
        contentType: Int,
        plaintext: ByteBuffer,
        writeKey: ByteArray,
        writeIv: ByteArray,
        sequenceNumber: Long,
        cipherSuite: CipherSuite,
        paddingLength: Int = 0,
    ): TlsByteBuf {
        require(sequenceNumber >= 0)
        require(paddingLength >= 0)
        val plaintextLength = plaintext.remaining()
        val payloadLength = plaintextLength + 1 + paddingLength + TLS_AEAD_TAG_LENGTH
        checkOutboundCipherTextRecord(contentType, payloadLength)
        return allocator.allocate(TLS_RECORD_HEADER_LENGTH + payloadLength).bufferApply {
            putTlsRecordHeader(TLS_CONTENT_TYPE_APPLICATION_DATA, payloadLength)
            val nonce = xorNonce(writeIv, sequenceNumber)
            val cipher = tlsAeadCipher(Cipher.ENCRYPT_MODE, writeKey, nonce, cipherSuite)
            cipher.updateAAD(slice(0, TLS_RECORD_HEADER_LENGTH))
            cipher.update(plaintext, this)
            allocator.allocate(1).bufferUse {
                put(contentType.toByte())
                rewind()
                cipher.update(this@bufferUse, this@bufferApply)
            }
            if (paddingLength > 0) {
                cipher.doFinal(zeroPadding(paddingLength), this)
            } else {
                cipher.doFinal(EMPTY_BUFFER, this)
            }
            rewind()
        }
    }

    private fun xorNonce(writeIv: ByteArray, sequenceNumber: Long): ByteArray {
        val nonce = writeIv.copyOf()
        for (index in 0 until Long.SIZE_BYTES) {
            nonce[nonce.size - 1 - index] =
                (nonce[nonce.size - 1 - index].toInt() xor (sequenceNumber ushr (index * 8)).toInt()).toByte()
        }
        return nonce
    }

    private fun tlsAeadCipher(
        mode: Int,
        key: ByteArray,
        nonce: ByteArray,
        cipherSuite: CipherSuite,
    ): Cipher {
        val cipher = tlsCipher(cipherSuite.aead)
        val keySpec = SecretKeySpec(key, if (cipherSuite.aead.startsWith("AES")) "AES" else "ChaCha20")
        if (cipherSuite.aead.startsWith("AES")) {
            cipher.init(mode, keySpec, GCMParameterSpec(cipherSuite.tagLen * 8, nonce))
        } else {
            cipher.init(mode, keySpec, IvParameterSpec(nonce))
        }
        return cipher
    }

    private fun countEmptyRecord() {
        consecutiveEmptyRecords++
        if (consecutiveEmptyRecords > TLS_MAX_CONSECUTIVE_EMPTY_RECORDS) {
            throw UnexpectMessageException("More than $TLS_MAX_CONSECUTIVE_EMPTY_RECORDS consecutive empty records")
        }
    }

    private fun checkedSequenceAfter(current: Long, count: Int): Long {
        require(count >= 0 && current <= Long.MAX_VALUE - count) { "TLS record sequence number overflow" }
        return current + count
    }

    private fun ByteBuffer.putTlsRecordHeader(contentType: Int, payloadLength: Int) {
        put(contentType.toByte())
        put(TLS_RECORD_VERSION_HIGH.toByte())
        put(TLS_RECORD_VERSION_LOW.toByte())
        put((payloadLength ushr 8).toByte())
        put(payloadLength.toByte())
    }
}
