package org.givashot.reality.relay

import io.netty.channel.Channel
import org.givashot.reality.config.Buffer
import java.util.concurrent.atomic.AtomicLong

class TcpRelaySessionFactory(
    private val proxyBufferConfig: Buffer.Config
) {

    private val globalCacheSize = AtomicLong(0)

    fun newRelaySession(logTagPrefix: String, downstream: Channel): TcpRelaySession {
        return TcpRelaySession(
            logTagPrefix, downstream,
            proxyBufferConfig.relayReadLowBufferMark,
            proxyBufferConfig.relayReadHighBufferMark,
            globalCacheSize,
            proxyBufferConfig.relayGlobalMaxReadBufferSize
        )
    }


}