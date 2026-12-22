package org.givashot.reality.crypto

import org.givashot.tls.buffer.TlsByteBuf
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.crypto.tlsCipher
import org.givashot.tls.crypto.tlsMac
import org.givashot.tls.ext.slice2ByteArray
import org.givashot.tls.handshake.ClientHelloP
import java.nio.ByteBuffer
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object RealityCrypto {
    private val label = "REALITY".toByteArray(Charsets.US_ASCII)

    fun calculateAuthKey(sharedSecret: ByteArray, clientHelloRandom: ByteBuffer): ByteArray {
        require(clientHelloRandom.remaining() == 32) { "ClientHello random must be 32 bytes" }
        return hkdfSha256(sharedSecret, clientHelloRandom.slice2ByteArray(len = 20), label, 32)
    }

    fun decryptSessionId(
        authKey: ByteArray,
        clientHello: ClientHelloP,
        allocator: TlsByteBufAllocator
    ): TlsByteBuf {
        require(authKey.size == 32 && clientHello.sessionId.remaining() == 32)
        val nonce = clientHello.random.slice2ByteArray(20, 12)
        val cipher = tlsCipher("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(authKey, "AES"),
            GCMParameterSpec(128, nonce),
        )
        val zeroSessionIdByteBuf = clientHello.aadWithZeroedSessionId(allocator)
        return zeroSessionIdByteBuf.use {
            cipher.updateAAD(zeroSessionIdByteBuf.buffer)
            val ciphertext = clientHello.sessionId.duplicate()
            allocator.allocate(cipher.getOutputSize(ciphertext.remaining())).bufferApply {
                val plaintextLength = cipher.doFinal(ciphertext, this)
                require(plaintextLength == 16) { "Plaintext must be 16 bytes" }
                rewind()
            }
        }
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "HKDF output length is out of range" }
        val prk = hmacSha256(salt, ikm)
        val output = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            previous = hmacSha256(prk, previous + info + counter.toByte())
            val copied = minOf(previous.size, length - offset)
            previous.copyInto(output, offset, 0, copied)
            offset += copied
            counter++
        }
        return output
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray =
        tlsMac("HmacSHA256").run {
            init(SecretKeySpec(key, algorithm))
            doFinal(data)
        }
}

class ByteArrayKey(val bytes: ByteArray) {
    override fun equals(other: Any?): Boolean = other is ByteArrayKey && bytes.contentEquals(other.bytes)
    override fun hashCode(): Int = bytes.contentHashCode()
}
