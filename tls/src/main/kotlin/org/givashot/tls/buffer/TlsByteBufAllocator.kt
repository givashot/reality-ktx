package org.givashot.tls.buffer

/**
 * Supplies the memory the TLS module allocates for record reassembly and AEAD input/output. The module only
 * depends on [java.nio.ByteBuffer] and this SPI, never on a concrete network framework's buffer type; a caller
 * that wants pooled/direct memory (for example Netty's `ByteBufAllocator`) plugs in an implementation here
 * without the TLS module ever referencing Netty types. Implementations can supply a [TlsByteBufOwner] carrying
 * allocator-specific ownership information for a transport adapter. The returned buffer's index zero must
 * correspond to index zero in that owner's allocation.
 */
fun interface TlsByteBufAllocator {
    fun allocate(capacity: Int): TlsByteBuf
}
