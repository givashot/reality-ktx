package org.givashot.tls.handshake

import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.crypto.CipherSuite
import org.givashot.tls.crypto.tlsMd
import java.nio.ByteBuffer

/**
 * Accumulates handshake messages; the hash algorithm is only known after cipher suite negotiation.
 */
internal class TranscriptHash(
    private val allocator: TlsByteBufAllocator
) : AutoCloseable {

    private companion object {
        const val INITIAL_CAPACITY = 1 shl 8
    }

    private var messages = allocator.allocate(INITIAL_CAPACITY)
    private var closed = false

    fun update(message: ByteBuffer) {
        checkOpen()
        val input = message.duplicate()
        ensureCapacity(input.remaining())
        messages.buffer.put(input)
    }

    fun hash(cipherSuite: CipherSuite): ByteArray {
        checkOpen()
        val input = messages.buffer.asReadOnlyBuffer().apply { flip() }
        return tlsMd(cipherSuite.hash).run {
            reset()
            update(input)
            digest()
        }
    }

    override fun close() {
        if (!closed) {
            messages.close()
            closed = true
        }
    }

    private fun ensureCapacity(additional: Int) {
        val current = messages.buffer
        if (additional <= current.remaining()) return

        val requiredCapacity = current.position().toLong() + additional
        require(requiredCapacity <= Int.MAX_VALUE) { "Transcript is too large" }
        var newCapacity = current.capacity().coerceAtLeast(INITIAL_CAPACITY)
        while (newCapacity < requiredCapacity) {
            newCapacity = (newCapacity.toLong() * 2)
                .coerceAtMost(Int.MAX_VALUE.toLong())
                .toInt()
        }

        val expanded = allocator.allocate(newCapacity).bufferApply {
            put(current.flip())
        }
        messages.close()
        messages = expanded
    }

    private fun checkOpen() {
        check(!closed) { "TranscriptHash is closed" }
    }

}
