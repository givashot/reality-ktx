package org.givashot.tls.buffer

import java.nio.ByteBuffer

/**
 * Growable byte queue backed by a [TlsByteBuf] obtained from [allocator]. Plugging in a pooled/direct allocator
 * (for example one backed by Netty's `ByteBufAllocator`) keeps record/handshake reassembly out of JVM heap churn.
 */
class TlsByteBufQueue(
    private val allocator: TlsByteBufAllocator,
    initialCapacity: Int = DEFAULT_CAPACITY,
    private val maxCapacity: Int = DEFAULT_MAX_CAPACITY,
) {

    companion object {
        private const val DEFAULT_CAPACITY = 1 shl 8
        private const val DEFAULT_MAX_CAPACITY = 1 shl 20
    }

    private var current: TlsByteBuf = allocator.allocate(initialCapacity)
    private var readIndex = 0
    private var writeIndex = 0
    private var open = true

    val size: Int
        get() {
            check(open)
            return writeIndex - readIndex
        }

    operator fun get(index: Int): Byte {
        check(open)
        require(index in 0 until size)
        return current.buffer.get(readIndex + index)
    }

    /**
     * Appends the remaining bytes of [input] into the queue without consuming [input]'s position.
     */
    fun append(input: ByteBuffer) {
        check(open)
        val length = input.remaining()
        if (length == 0) return
        ensureCapacity(length)
        current.buffer.put(writeIndex, input, input.position(), length)
        writeIndex += length
    }

    /**
     * Copies out `[start, endExclusive)` into a fresh buffer from [allocator]; the caller owns and must close it.
     */
    fun copyRange(start: Int, endExclusive: Int): TlsByteBuf {
        check(open)
        require(start in 0..size && endExclusive in start..size)
        val length = endExclusive - start
        return allocator.allocate(length).bufferApply {
            if (length > 0) {
                put(0, current.buffer, readIndex + start, length)
            }
        }
    }

    fun discard(count: Int) {
        check(open)
        require(count in 0..size)
        readIndex += count
        if (readIndex == writeIndex) {
            readIndex = 0
            writeIndex = 0
        }
    }

    /**
     * Resets the read/write cursors but keeps the backing buffer, so a reused queue avoids reallocating it.
     */
    fun clear() {
        check(open)
        readIndex = 0
        writeIndex = 0
    }

    /**
     * Releases the backing buffer back to [allocator]. Call when the queue itself is being torn down.
     */
    fun release() {
        check(open)
        open = false
        current.close()
        readIndex = 0
        writeIndex = 0
    }

    private fun ensureCapacity(additional: Int) {
        if (current.buffer.capacity() - writeIndex >= additional) return

        val currentSize = size
        if (current.buffer.capacity() - currentSize >= additional) {
            // Enough room once the already-consumed prefix is dropped: shift left in place. Forward,
            // index-ascending copying is safe here because the destination index is always <= the source index.
            val backing = current.buffer
            for (i in 0 until currentSize) {
                backing.put(i, backing.get(readIndex + i))
            }
            readIndex = 0
            writeIndex = currentSize
            return
        }

        val requiredCapacity = currentSize + additional
        require(requiredCapacity <= maxCapacity) {
            "requiredCapacity is too large"
        }
        var newCapacity = current.buffer.capacity().coerceAtLeast(1)
        while (newCapacity < requiredCapacity) {
            newCapacity = (newCapacity.toLong() * 2)
                .coerceAtMost(Int.MAX_VALUE.toLong())
                .toInt()
        }
        val expanded = allocator.allocate(newCapacity).bufferApply {
            if (currentSize > 0) {
                put(0, current.buffer, readIndex, currentSize)
            }
        }
        current.close()
        current = expanded
        readIndex = 0
        writeIndex = currentSize
    }
}
