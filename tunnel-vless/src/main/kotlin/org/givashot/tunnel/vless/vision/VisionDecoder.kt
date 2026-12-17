package org.givashot.tunnel.vless.vision

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.buffer.TlsByteBufQueue
import org.givashot.tunnel.vless.const.*
import org.slf4j.LoggerFactory
import java.nio.ByteBuffer

class VisionDecoder(
    logTagPrefix: String,
    private val allocator: TlsByteBufAllocator
) {

    private val logger = LoggerFactory.getLogger("$logTagPrefix#VisionDecoder")

    private val buffered = TlsByteBufQueue(allocator)
    private var firstFrame = true

    var decoding = true

    var directRelay = false

    private fun Byte.unsigned(): Int = toInt() and 0xFF

    /**
     * Decodes all complete frames in [input], returning their content concatenated in frame order.
     */
    fun decode(input: ByteBuffer): TlsByteBuf {
        check(decoding) { "when decode end or direct relay, cannot decode anymore" }
        buffered.append(input)
        while (decoding) {
            val offset = if (firstFrame) VLESS_UUID_LENGTH else 0
            if (buffered.size < offset + VISION_FRAME_HEADER_LENGTH) break

            val command = buffered[offset].unsigned()
            val contentLength = (buffered[offset + 1].unsigned() shl 8) or
                    buffered[offset + 2].unsigned()
            val paddingLength = (buffered[offset + 3].unsigned() shl 8) or
                    buffered[offset + 4].unsigned()
            val frameLength = offset + VISION_FRAME_HEADER_LENGTH + contentLength + paddingLength
            if (buffered.size < frameLength) {
                break
            }

            val contentOffset = offset + VISION_FRAME_HEADER_LENGTH
            val decoded = buffered.copyRange(contentOffset, contentOffset + contentLength)
            buffered.discard(frameLength)
            firstFrame = false

            when (command) {
                VISION_COMMAND_PADDING_CONTINUE -> Unit
                VISION_COMMAND_PADDING_END -> decoding = false
                VISION_COMMAND_PADDING_DIRECT -> {
                    decoding = false
                    directRelay = true
                }

                else -> {
                    decoded.close()
                    throw IllegalArgumentException("Unknown Vision command: $command")
                }
            }

            if (!decoding && buffered.size > 0) {
                decoded.close()
                throw IllegalArgumentException("Data follows terminal Vision frame")
            }
            logger.atDebug().log {
                "decoded with input = ${input.remaining()}, cmd = $command, content = $contentLength, " +
                        "padding = $paddingLength, frame = $frameLength"
            }
            return decoded
        }
        logger.atDebug().log {
            "decode called with input = ${input.remaining()}, returned none, need more bytes"
        }
        return allocator.allocate(0)
    }

    fun release() {
        buffered.release()
    }
}
