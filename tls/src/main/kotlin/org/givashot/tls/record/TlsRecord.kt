package org.givashot.tls.record

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.constant.TLS_RECORD_HEADER_LENGTH
import java.nio.ByteBuffer

/**
 * A framed record: [encodedRecord] is the full wire bytes (header + body), owned by this message until [close]d.
 */
class TlsRecord(
    val recordLength: Int,
    val encodedRecord: TlsByteBuf,
    val contentType: Int,
    val tlsVersionHigh: Int,
    val tlsVersionLow: Int,
    val payloadLength: Int,
) : AutoCloseable {

    val header: ByteBuffer
        get() = encodedRecord.buffer.slice(0, TLS_RECORD_HEADER_LENGTH)

    /**
     * A fresh view of the body portion (after the 5-byte header); each access gets independent position/limit.
     */
    val payload: ByteBuffer
        get() = encodedRecord.buffer.slice(TLS_RECORD_HEADER_LENGTH, payloadLength)

    override fun close() = encodedRecord.close()
}
