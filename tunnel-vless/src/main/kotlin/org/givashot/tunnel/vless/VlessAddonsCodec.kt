package org.givashot.tunnel.vless

import org.givashot.tls.ext.read2Slice
import org.givashot.tls.ext.skip
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

/**
 * Minimal protobuf codec for Xray's `Addons` message (`string Flow = 1; bytes Seed = 2;`), kept dependency-free.
 *
 * Decoding follows proto3 rules: unknown fields are skipped, the last occurrence of a field wins, and the flow must
 * be valid UTF-8. Encoding omits empty fields, so an empty [VlessAddons] encodes to zero bytes.
 */
object VlessAddonsCodec {

    private const val FIELD_FLOW = 1
    private const val FIELD_SEED = 2

    private const val WIRE_VARINT = 0
    private const val WIRE_FIXED64 = 1
    private const val WIRE_LENGTH_DELIMITED = 2
    private const val WIRE_FIXED32 = 5

    private const val MAX_VARINT_BYTES = 10

    private val TLS_CHARSET_DECODER = ThreadLocal.withInitial {
        Charsets.UTF_8.newDecoder()
    }

    /** @throws IllegalArgumentException when [bytes] is not a well-formed `Addons` message. */
    fun decode(bytes: ByteBuffer): VlessAddons {
        if (!bytes.hasRemaining()) return VlessAddons.EMPTY
        val cursor = Cursor(bytes)
        var flow = ""
        var seed = bytes.read2Slice(0).asReadOnlyBuffer()
        while (cursor.hasRemaining()) {
            val tag = cursor.readVarint()
            val fieldNumber = tag ushr 3
            val wireType = (tag and 7).toInt()
            if (fieldNumber == 0L || fieldNumber > Int.MAX_VALUE) {
                throw IllegalArgumentException("Invalid VLESS addons field number: $fieldNumber")
            }
            when (fieldNumber.toInt()) {
                FIELD_FLOW -> flow = decodeUtf8(cursor.readLengthDelimited(wireType))
                FIELD_SEED -> seed = cursor.readLengthDelimited(wireType)
                else -> cursor.skip(wireType)
            }
        }
        return VlessAddons(flow, seed)
    }

    private fun decodeUtf8(bytes: ByteBuffer): String = try {
        TLS_CHARSET_DECODER.get()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(bytes)
            .toString()
    } catch (_: CharacterCodingException) {
        throw IllegalArgumentException("VLESS addons flow is not valid UTF-8")
    }

    private class Cursor(private val bytes: ByteBuffer) {

        fun hasRemaining(): Boolean = bytes.hasRemaining()

        fun readVarint(): Long {
            var result = 0L
            for (index in 0 until MAX_VARINT_BYTES) {
                if (!bytes.hasRemaining()) throw IllegalArgumentException("Truncated VLESS addons varint")
                val byte = bytes.get().toInt()
                result = result or ((byte and 0x7F).toLong() shl (7 * index))
                if (byte and 0x80 == 0) return result
            }
            throw IllegalArgumentException("Malformed VLESS addons varint")
        }

        fun readLengthDelimited(wireType: Int): ByteBuffer {
            if (wireType != WIRE_LENGTH_DELIMITED) {
                throw IllegalArgumentException("Unexpected VLESS addons wire type: $wireType")
            }
            val length = readVarint()
            if (length < 0 || length > bytes.remaining()) {
                throw IllegalArgumentException("Truncated VLESS addons field")
            }
            return bytes.read2Slice(length.toInt()).asReadOnlyBuffer()
        }

        fun skip(wireType: Int) {
            when (wireType) {
                WIRE_VARINT -> readVarint()
                WIRE_FIXED64 -> bytes.skip(8)
                WIRE_LENGTH_DELIMITED -> readLengthDelimited(wireType)
                WIRE_FIXED32 -> bytes.skip(4)
                else -> throw IllegalArgumentException("Unsupported VLESS addons wire type: $wireType")
            }
        }

    }
}
