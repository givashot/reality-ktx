package org.givashot.tls.ext

import java.nio.ByteBuffer

val EMPTY_BUFFER: ByteBuffer = ByteBuffer.allocate(0).asReadOnlyBuffer()

private val ZERO_PADDING = ByteBuffer.allocate(0xFFFF).asReadOnlyBuffer()

fun zeroPadding(length: Int): ByteBuffer {
    require(length <= 0xFFFF)
    return ZERO_PADDING.slice(0, length)
}

fun ByteBuffer.read2ByteArray(): ByteArray {
    return ByteArray(remaining()).also { get(it) }
}

fun ByteBuffer.slice2ByteArray(pos: Int = 0, len: Int): ByteArray {
    require(pos >= 0 && len >= 0 && capacity() >= pos + len)
    return ByteArray(len).also { slice(pos, len).get(it) }
}

fun ByteBuffer.readUint16(): Int =
    getShort().toInt() and 0xFFFF

fun ByteBuffer.writeUint16(value: Int) {
    putShort(value.toShort())
}

fun ByteBuffer.read2Slice(length: Int): ByteBuffer {
    val pos = position()
    return slice(pos, length).also {
        this@read2Slice.position(pos + length)
    }
}

fun ByteBuffer.skip(len: Int) {
    require(len >= 0 && len <= remaining())
    position(position() + len)
}
