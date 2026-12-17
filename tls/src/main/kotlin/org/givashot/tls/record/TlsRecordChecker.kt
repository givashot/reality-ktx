package org.givashot.tls.record

import org.givashot.tls.connection.UnexpectedRecordException
import org.givashot.tls.constant.*

fun checkInboundRecord(contentType: Int, tlsVersionHigh: Int, payloadLength: Int) {
    require(contentType in TLS_CONTENT_TYPE_CCS..TLS_CONTENT_TYPE_APPLICATION_DATA) {
        "Invalid TLS record content type: $contentType"
    }
    require(tlsVersionHigh == TLS_RECORD_VERSION_HIGH) {
        "Invalid TLS record legacy version: 0x${tlsVersionHigh.toString(16)}"
    }
    val maxPayloadSize = if (contentType == TLS_CONTENT_TYPE_APPLICATION_DATA) {
        TLS_MAX_PAYLOAD_SIZE_CIPHERTEXT_PHASE
    } else {
        TLS_MAX_PAYLOAD_SIZE_PLAINTEXT_PHASE
    }
    require(payloadLength <= maxPayloadSize) { "TLS record exceeds maximum size limit" }
}

fun TlsRecord.checkInboundRecordBeforeDecode() {
    require(recordLength >= TLS_RECORD_HEADER_LENGTH + 1 + TLS_AEAD_TAG_LENGTH)
    require(contentType == TLS_CONTENT_TYPE_APPLICATION_DATA)
    require(tlsVersionHigh == TLS_RECORD_VERSION_HIGH)
    require(tlsVersionLow == TLS_RECORD_VERSION_LOW)
}

fun checkInboundRecordAfterDecode(contentType: Int) {
    if (contentType !in TLS_CONTENT_TYPE_ALERT..TLS_CONTENT_TYPE_APPLICATION_DATA) {
        throw UnexpectedRecordException(contentType, "protected record")
    }
}

fun checkOutboundPlaintextRecord(contentType: Int, payloadLength: Int) {
    require(
        contentType in TLS_CONTENT_TYPE_CCS..TLS_CONTENT_TYPE_HANDSHAKE
                && payloadLength <= TLS_MAX_PAYLOAD_SIZE_PLAINTEXT_PHASE
    ) {
        "Invalid contentType: $contentType or payloadLength exceeds maximum size limit in plaintext phase"
    }
}

fun checkOutboundCipherTextRecord(contentType: Int, payloadLength: Int) {
    require(
        contentType in TLS_CONTENT_TYPE_ALERT..TLS_CONTENT_TYPE_APPLICATION_DATA
                && payloadLength <= TLS_MAX_PAYLOAD_SIZE_CIPHERTEXT_PHASE
    ) {
        "Invalid contentType: $contentType or payloadLength exceeds maximum size limit in ciphertext phase"
    }
}