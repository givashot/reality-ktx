package org.givashot.tls.connection

import org.givashot.tls.buffer.TlsByteBuf

abstract class TlsUsageException(val replyAlertRecord: TlsByteBuf) : Exception() {
    abstract val description: String

    override val message: String?
        get() = description
}

class TlsUsageInvalidStateException(val operation: String, val state: String, replyAlertRecord: TlsByteBuf) :
    TlsUsageException(replyAlertRecord) {
    override val description: String
        get() = "$operation is not valid in state $state"
}

class TlsUsageInvalidArgumentException(val reason: String, replyAlertRecord: TlsByteBuf) :
    TlsUsageException(replyAlertRecord) {
    override val description: String
        get() = reason
}