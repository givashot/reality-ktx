package org.givashot.tls.handshake

import org.givashot.tls.connection.DecodeErrorException
import org.givashot.tls.constant.TLS_HANDSHAKE_MAX_BODY_LENGTH

fun checkInboundMessage(bodyLength: Int) {
    if (bodyLength > TLS_HANDSHAKE_MAX_BODY_LENGTH) {
        throw DecodeErrorException("Handshake message exceeds maximum bodyLength of $bodyLength bytes")
    }
}

fun checkOutboundMessage(handshakeType: Int, bodyLength: Int) {
    require(handshakeType in 0..255 && bodyLength <= TLS_HANDSHAKE_MAX_BODY_LENGTH)
}

fun ServerHello.checkOutboundServerHello() {
    var extensionsLength = 0L
    extensions.forEach { (type, data) ->
        require(type in 0..0xFFFF) { "ServerHello extension type is invalid" }
        require(data.buffer.remaining() <= 0xFFFF) { "ServerHello extension is too large" }
        extensionsLength += 4L + data.buffer.remaining()
    }
    require(extensionsLength <= 0xFFFF) { "ServerHello extensions are too large" }

    require(sessionId.remaining() <= 32) { "ServerHello session ID is too large" }
    require(random.buffer.remaining() == 32) { "ServerHello random must be 32 bytes" }
    require(legacyVersion in 0..0xFFFF)
    require(cipherSuite in 0..0xFFFF)
}