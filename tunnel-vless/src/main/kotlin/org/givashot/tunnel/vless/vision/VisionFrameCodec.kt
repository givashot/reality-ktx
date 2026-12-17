package org.givashot.tunnel.vless.vision

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import java.nio.ByteBuffer

class VisionFrameCodec(
    logTagPrefix: String,
    uuid: TlsByteBuf,
    allocator: TlsByteBufAllocator,
    policy: VisionPaddingPolicy
) {

    val serverEncoder by lazy { VisionServerEncoder(logTagPrefix, uuid, allocator, policy) }

    val decoder by lazy { VisionDecoder(logTagPrefix, allocator) }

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
