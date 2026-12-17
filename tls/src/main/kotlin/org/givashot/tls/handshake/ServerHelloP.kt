package org.givashot.tls.handshake

import org.givashot.tls.constant.TLS_HANDSHAKE_EXTENSION_SUPPORTED_VERSIONS_KEY
import org.givashot.tls.constant.TLS_VERSION_1_3
import org.givashot.tls.ext.readUint16
import java.nio.ByteBuffer

/**
 * ServerHello for parse
 */
class ServerHelloP(
    val legacyVersion: Int,
    val random: ByteBuffer,
    val sessionId: ByteBuffer,
    val cipherSuite: Int,
    /**
     * Extensions in wire/insertion order.
     */
    val extensions: LinkedHashMap<Int, ByteBuffer>,
) {
    val extensionOrder: List<Int> get() = extensions.keys.toList()

    /**
     * The negotiated protocol version: the supported_versions extension when present (TLS 1.3),
     * otherwise the legacy_version field.
     */
    val selectedVersion: Int
        get() {
            val data = extensions[TLS_HANDSHAKE_EXTENSION_SUPPORTED_VERSIONS_KEY]?.duplicate()
            return if (data != null && data.remaining() == 2) {
                data.readUint16()
            } else {
                legacyVersion
            }
        }

    val isTls13: Boolean get() = selectedVersion == TLS_VERSION_1_3
}
