package org.givashot.reality.config

import com.sksamuel.hoplite.ConfigAlias

data class ServerConfig(
    val port: Int,
    val reality: Reality,
    @ConfigAlias("fallback-dest")
    val fallbackDest: FallbackDest,
    val buffer: Buffer
)

data class Reality(
    @ConfigAlias("private-key")
    val privateKey: String,
    @ConfigAlias("short-ids")
    val shortIds: List<String>,
    @ConfigAlias("acceptable-snis")
    val acceptableSnis: List<String>,
    @ConfigAlias("allowed-clock-skew-seconds")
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
        @ConfigAlias("netty-write-low-buffer-mark")
        val nettyWriteLowBufferMark: Int,
        @ConfigAlias("netty-write-high-buffer-mark")
        val nettyWriteHighBufferMark: Int,
        @ConfigAlias("relay-read-low-buffer-mark")
        val relayReadLowBufferMark: Int,
        @ConfigAlias("relay-read-hign-buffer-mark")
        val relayReadHighBufferMark: Int,
        @ConfigAlias("relay-global-max-read-buffer-size")
        val relayGlobalMaxReadBufferSize: Long,
    )
}