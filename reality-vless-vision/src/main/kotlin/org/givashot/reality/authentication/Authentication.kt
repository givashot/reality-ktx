package org.givashot.reality.authentication

import io.netty.buffer.ByteBufUtil
import org.givashot.reality.config.Authentication
import org.givashot.reality.crypto.RealityCrypto
import org.givashot.reality.ext.toHexByteArrayPadded
import org.givashot.tls.buffer.TlsByteBufAllocator
import org.givashot.tls.crypto.calcSharedSecret
import org.givashot.tls.crypto.x25519PrivateKeyFromBase64
import org.givashot.tls.ext.read2ByteArray
import org.givashot.tls.ext.read2Slice
import org.givashot.tls.ext.skip
import org.givashot.tls.handshake.ClientHelloP
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.abs

sealed interface AuthResult {
    @Suppress("ArrayInDataClass")
    data class Success(val authKey: ByteArray) : AuthResult
    data class Failure(val reason: Any? = null) : AuthResult
}

class Authenticator(
    realityConfig: Authentication,
) {

    private val acceptableSnis = realityConfig.acceptableSnis.toTypedArray()

    private val serverPrivateKey = realityConfig.privateKey
        .takeIf { it.isNotBlank() }
        ?.let(::x25519PrivateKeyFromBase64) ?: throw IllegalArgumentException("private key is missing")

    private val expectedShortIds = realityConfig.shortIds.map {
        ByteBuffer.wrap(it.toHexByteArrayPadded()).asReadOnlyBuffer()
    }.toTypedArray()

    private val allowedClockSkewSeconds = realityConfig.allowedClockSkewSeconds

    fun doAuth(clientHello: ClientHelloP, allocator: TlsByteBufAllocator): AuthResult {
        var authFailed = true
        var authKey: ByteArray? = null
        var failedReason: String? = null
        try {
            val sni = clientHello.sni ?: throw Exception("sni is missing")
            if (sni in acceptableSnis) {
                val clientPK = clientHello.clientX25519PubKey ?: throw Exception("Client public key is missing")
                val sharedSecret = calcSharedSecret(serverPrivateKey, clientPK)
                authKey = RealityCrypto.calculateAuthKey(sharedSecret, clientHello.random)
                RealityCrypto.decryptSessionId(
                    authKey,
                    clientHello,
                    allocator
                ).bufferUse {
                    order(ByteOrder.BIG_ENDIAN)
                    skip(4)
                    val timestamp = getInt().toLong() and 0xffffffffL
                    val shortId = read2Slice(8)
                    val nowSeconds = System.currentTimeMillis() / 1000
                    if (abs(nowSeconds - timestamp) <= allowedClockSkewSeconds) {
                        if (expectedShortIds.isEmpty()
                            || shortId in expectedShortIds
                        ) {
                            // auth success
                            authFailed = false
                        } else {
                            failedReason =
                                "short ${ByteBufUtil.hexDump(shortId.read2ByteArray())} not in expectedShortIds"
                        }
                    } else {
                        failedReason = "timestamp exceeds the allowed skew range"
                    }
                }
            } else {
                failedReason = "sni $sni not in acceptableSnis: ${acceptableSnis.contentToString()}"
            }
        } catch (e: Throwable) {
            failedReason = e.message
        }
        return if (authFailed) {
            AuthResult.Failure(failedReason)
        } else {
            AuthResult.Success(authKey!!)
        }
    }

}
