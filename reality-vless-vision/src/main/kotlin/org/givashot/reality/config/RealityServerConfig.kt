package org.givashot.reality.config

data class RealityServerConfig(
    val port: Int,
    val authentication: Authentication,
    val fallbackDest: FallbackDest,
    val buffer: Buffer,
)

data class Authentication(
    val privateKey: String,
    val shortIds: List<String>,
    val acceptableSnis: List<String>,
    val allowedClockSkewSeconds: Int
)

data class FallbackDest(
    val host: String,
    val port: Int
)

data class Buffer(
    val fallback: Config,
    val proxy: Config,
) {
    data class Config(
        val nettyWriteLowBufferMark: Int,
        val nettyWriteHighBufferMark: Int,
        val relayReadLowBufferMark: Int,
        val relayReadHighBufferMark: Int,
        val relayGlobalMaxReadBufferSize: Long,
    )
}