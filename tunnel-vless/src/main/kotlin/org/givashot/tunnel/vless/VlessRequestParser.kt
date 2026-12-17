package org.givashot.tunnel.vless

import org.givashot.tls.ext.read2Slice
import org.givashot.tunnel.vless.const.*
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Parses a VLESS request from [ByteBuffer.remaining]. The input position is not changed. Variable-length
 * fields in a completed header are slices of the input and remain valid only while its storage is valid.
 */
object VlessRequestParser {

    private val HEX_CHARS = "0123456789abcdef".toCharArray()

    /**
     * Returns [VlessParseResult.NeedMoreData] for an incomplete header.
     */
    fun parse(input: ByteBuffer): VlessParseResult {
        input.order(ByteOrder.BIG_ENDIAN)
        val start = input.position()
        if (input.remaining() < VLESS_VERSION_LENGTH + VLESS_UUID_LENGTH + VLESS_ADD_ON_LENGTH_DESC) {
            return VlessParseResult.NeedMoreData
        }
        val version = input.get()
        val uuid = input.read2Slice(VLESS_UUID_LENGTH).asReadOnlyBuffer()
        val addonsLength = input.get().unsigned()
        if (input.remaining() < addonsLength + VLESS_COMMAND_LENGTH + VLESS_PORT_LENGTH + VLESS_ADDRESS_TYPE_LENGTH) {
            return VlessParseResult.NeedMoreData
        }
        val addons = input.read2Slice(addonsLength).asReadOnlyBuffer()
        val command = input.get().unsigned()
        val port = input.getShort().toInt() and 0xFFFF
        val addressType = input.get().unsigned()
        val addressLength = when (addressType) {
            VLESS_ADDRESS_TYPE_IPV4 -> VLESS_ADDRESS_TYPE_IPV4_LENGTH
            VLESS_ADDRESS_TYPE_IPV6 -> VLESS_ADDRESS_TYPE_IPV6_LENGTH
            VLESS_ADDRESS_TYPE_DOMAIN -> {
                if (input.remaining() < VLESS_ADDRESS_TYPE_DOMAIN_LENGTH_DESC) return VlessParseResult.NeedMoreData
                input.get().unsigned()
            }

            else -> throw IllegalArgumentException("Unknown VLESS address type: $addressType")
        }
        if (input.remaining() < addressLength) return VlessParseResult.NeedMoreData
        val address = input.read2Slice(addressLength).asReadOnlyBuffer()
        val host = when (addressType) {
            VLESS_ADDRESS_TYPE_DOMAIN -> Charsets.UTF_8.decode(address).toString()
            VLESS_ADDRESS_TYPE_IPV4 -> ipv4Address(address)
            VLESS_ADDRESS_TYPE_IPV6 -> ipv6Address(address)
            else -> throw IllegalArgumentException("Unknown VLESS address type: $addressType")
        }
        val uuidStr = uuid.duplicate().toUuidStr()
        return VlessParseResult.Complete(
            VlessRequestHeader(
                version, uuid, uuidStr,
                VlessAddonsCodec.decode(addons),
                command, host, port
            ),
            input.position() - start,
        )
    }

    private fun ipv4Address(address: ByteBuffer): String =
        (0 until 4).joinToString(".") { address.get().unsigned().toString() }

    private fun ipv6Address(address: ByteBuffer): String {
        // InetAddress renders IPv4-mapped IPv6 addresses as IPv4 literals.
        if ((0 until 10).all { address.get().toInt() == 0 } &&
            address.get().unsigned() == 0xFF && address.get().unsigned() == 0xFF
        ) {
            return ipv4Address(address.slice(12, 4))
        }
        val bytes = address.order(ByteOrder.BIG_ENDIAN)
        return (0 until 8).joinToString(":") { (bytes.short.toInt() and 0xFFFF).toString(16) }
    }

    private fun Byte.unsigned(): Int = toInt() and 0xFF

    private fun ByteBuffer.toUuidStr(): String {
        require(remaining() == 16)
        val out = CharArray(36)
        var outIdx = 0

        fun appendHex(value: Long, digits: Int) {
            for (digit in digits - 1 downTo 0) {
                out[outIdx++] = HEX_CHARS[((value ushr (digit * 4)) and 0x0F).toInt()]
            }
        }

        appendHex(int.toLong() and 0xFFFFFFFFL, 8)
        out[outIdx++] = '-'
        repeat(3) {
            appendHex(short.toLong() and 0xFFFFL, 4)
            out[outIdx++] = '-'
        }
        appendHex(int.toLong() and 0xFFFFFFFFL, 8)
        appendHex(short.toLong() and 0xFFFFL, 4)
        return String(out)
    }
}

sealed interface VlessParseResult {
    data object NeedMoreData : VlessParseResult

    /** [consumed] is relative to the input's original position. */
    data class Complete(val header: VlessRequestHeader, val consumed: Int) : VlessParseResult
}
