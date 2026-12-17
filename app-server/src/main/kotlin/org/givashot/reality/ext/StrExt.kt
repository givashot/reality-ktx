package org.givashot.reality.ext

fun String.shortenLogHost(): String {
    return if (length > 20) {
        take(10) + takeLast(10)
    } else {
        this
    }
}
