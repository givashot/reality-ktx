package org.givashot.tls.record

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.buffer.TlsByteBufQueue
import org.givashot.tls.constant.TLS_RECORD_HEADER_LENGTH
import java.nio.ByteBuffer

class TlsRecordDecoder(
    private val allocator: TlsByteBufAllocator,
) {
    private val buffered = TlsByteBufQueue(allocator = allocator)

    fun feed(bytes: ByteBuffer): List<TlsRecord> {
        if (!bytes.hasRemaining()) return emptyList()
        buffered.append(bytes)
        val records = ArrayList<TlsRecord>()
        try {
            while (buffered.size >= TLS_RECORD_HEADER_LENGTH) {
                val payloadLength = ((buffered[3].toInt() and 0xFF) shl 8) or (buffered[4].toInt() and 0xFF)
                val recordLength = TLS_RECORD_HEADER_LENGTH + payloadLength
                if (buffered.size < recordLength) {
                    break
                }
                val tlsVersionHigh = buffered[1].toInt() and 0xFF
                val contentType = buffered[0].toInt() and 0xFF
                checkInboundRecord(contentType, tlsVersionHigh, payloadLength)
                records.add(
                    TlsRecord(
                        recordLength = recordLength,
                        encodedRecord = buffered.copyRange(0, recordLength),
                        contentType = contentType,
                        tlsVersionHigh = buffered[1].toInt() and 0xFF,
                        tlsVersionLow = buffered[2].toInt() and 0xFF,
                        payloadLength = payloadLength
                    )
                )
                buffered.discard(recordLength)
            }
        } catch (e: Exception) {
            records.forEach { it.close() }
            throw e
        }
        return records
    }

    /**
     * Returns and removes the bytes of an incomplete record that has been fed but not yet framed.
     */
    fun drainBuffered(): TlsByteBuf {
        val bytes = buffered.copyRange(0, buffered.size)
        buffered.clear()
        return bytes
    }

    fun bufferSize(): Int = buffered.size

    fun release() {
        buffered.release()
    }
}
