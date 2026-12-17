package org.givashot.tls.buffer

import java.nio.ByteBuffer

/** The owner of a buffer allocation; implementations may carry allocator-specific ownership information. */
fun interface TlsByteBufOwner : AutoCloseable {
    override fun close()
}

/**
 * An exclusively owned view of an allocation. Close it once finished, or transfer ownership to a new view or
 * another consumer. After a successful transfer, this object must not be accessed or closed.
 *
 * [buffer] and any views obtained from it are valid only while this object owns the allocation. The initial buffer's
 * index zero must correspond to index zero of [owner]'s allocation. Ownership operations are not thread-safe.
 */
class TlsByteBuf(
    private val view: ByteBuffer,
    private val owner: TlsByteBufOwner,
) : AutoCloseable {

    private enum class State { OWNED, TRANSFERRED, CLOSED }

    private var state = State.OWNED

    val buffer: ByteBuffer
        get() {
            checkOwned()
            return view
        }

    fun bufferApply(block: ByteBuffer.() -> Unit): TlsByteBuf {
        block(buffer)
        return this
    }

    /**
     * Try calls the specified function [block] with `buffer` value as its receiver and returns `this` value., close if exception caught
     */
    fun tryBufferApply(block: ByteBuffer.() -> Unit): TlsByteBuf {
        try {
            block(buffer)
            return this
        } catch (e: Exception) {
            close()
            throw e
        }
    }

    /**
     * Try calls the specified function [block] with `buffer` value as its argument and returns its result, close if exception caught
     */
    fun <T> tryBufferLet(block: ByteBuffer.() -> T): T {
        try {
            return block(buffer)
        } catch (e: Exception) {
            close()
            throw e
        }
    }

    fun <R> bufferUse(block: ByteBuffer.() -> R): R {
        return use {
            block(buffer)
        }
    }

    fun transferSlice(index: Int, length: Int): TlsByteBuf {
        checkOwned()
        require(index >= 0 && length >= 0 && index <= view.remaining() - length) { "Invalid buffer slice" }
        val slice = view.slice(index, length)
        val result = TlsByteBuf(slice, owner)
        state = State.TRANSFERRED
        return result
    }

    fun <T> transfer(consumer: (owner: TlsByteBufOwner, bytes: ByteBuffer) -> T): T {
        checkOwned()
        val result = consumer(owner, view)
        state = State.TRANSFERRED
        return result
    }

    override fun close() {
        when (state) {
            State.OWNED -> {
                state = State.CLOSED
                owner.close()
            }

            State.CLOSED -> Unit
            State.TRANSFERRED -> error("Buffer ownership was transferred")
        }
    }

    private fun checkOwned() {
        check(state == State.OWNED) { "Buffer is no longer owned" }
    }
}