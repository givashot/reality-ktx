package org.givashot.reality.buffer

import io.netty.buffer.ByteBuf
import io.netty.buffer.ByteBufAllocator
import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.buffer.TlsByteBufOwner

/**
 * Bridges the TLS module's [TlsByteBufAllocator] SPI to Netty's pooled/direct memory. The TLS module itself never
 * references Netty types; this adapter lives in app-server, which owns the Netty dependency.
 */
class NettyTlsByteBufAllocator(private val alloc: ByteBufAllocator) : TlsByteBufAllocator {
    override fun allocate(capacity: Int): TlsByteBuf {
        val buf = alloc.directBuffer(capacity)
        var completed = false
        try {
            val result = TlsByteBuf(buf.nioBuffer(0, capacity), NettyTlsByteBufOwner(buf))
            completed = true
            return result
        } finally {
            if (!completed) buf.release()
        }
    }
}

private class NettyTlsByteBufOwner(val buffer: ByteBuf) : TlsByteBufOwner {
    override fun close() {
        buffer.release()
    }
}

fun TlsByteBuf.transferToByteBuf(): ByteBuf {
    return transfer { owner, bytes ->
        require(owner is NettyTlsByteBufOwner) { "TlsByteBuf not owned by Netty ByteBuf" }
        // A non-retained slice takes over the owner's existing reference.
        owner.buffer.slice(bytes.position(), bytes.remaining())
    }
}

fun List<TlsByteBuf>.transferToCompositeBuffer(alloc: ByteBufAllocator): ByteBuf {
    return alloc.compositeBuffer(size.coerceAtLeast(1)).apply {
        this@transferToCompositeBuffer.forEach {
            addComponent(true, it.transferToByteBuf())
        }
    }
}
