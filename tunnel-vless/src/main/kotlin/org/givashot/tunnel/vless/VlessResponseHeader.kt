package org.givashot.tunnel.vless

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator

object VlessResponseHeader {

    /** Response header: the request version echoed back, followed by a zero-length addons field. */
    fun encode(requestVersion: Byte, allocator: TlsByteBufAllocator): TlsByteBuf {
        return allocator.allocate(2).bufferApply {
            put(requestVersion)
            put(0)
            rewind()
        }
    }
}
