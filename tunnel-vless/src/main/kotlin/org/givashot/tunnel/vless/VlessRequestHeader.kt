package org.givashot.tunnel.vless

import java.nio.ByteBuffer

/**
 * A parsed VLESS request header with all fields as sent by the client. Semantic checks such as the UUID,
 * the command, and the target are left to the caller.
 *
 * @property version the protocol version byte, echoed back in the response header.
 * @property uuid the 16-byte user ID as sent, not validated.
 * @property decodedAddons decoded as the Xray `Addons` protobuf message; the flow is not validated.
 * @property command the command byte, for example 1 for TCP.
 * @property host the target as a domain name (possibly empty) or an IP literal.
 * @property port the target port as sent, possibly 0.
 *
 * Buffer properties are read-only slices of the parser input and share its lifetime.
 */
data class VlessRequestHeader(
    val version: Byte,
    val uuid: ByteBuffer,
    val uuidStr: String,
    val decodedAddons: VlessAddons,
    val command: Int,
    val host: String,
    val port: Int,
) {

    /** The requested flow, empty when none. */
    val flow: String get() = decodedAddons.flow
}
