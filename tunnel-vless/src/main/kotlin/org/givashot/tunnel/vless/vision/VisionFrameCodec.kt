package org.givashot.tunnel.vless.vision

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import java.nio.ByteBuffer

class VisionFrameCodec(
    uuid: TlsByteBuf,
    allocator: TlsByteBufAllocator,
    private val policy: VisionPaddingPolicy = VisionPaddingPolicy.DEFAULT,
) {

    val serverEncoder by lazy { VisionServerEncoder(uuid, allocator, policy) }

    val decoder by lazy { VisionDecoder(allocator) }

    fun serverEncode(input: ByteBuffer): TlsByteBuf {
        return serverEncoder.encode(input)
    }

    fun decode(input: ByteBuffer): TlsByteBuf {
        return decoder.decode(input)
    }

    fun serverRelease() {
        serverEncoder.release()
        decoder.release()
    }

}
