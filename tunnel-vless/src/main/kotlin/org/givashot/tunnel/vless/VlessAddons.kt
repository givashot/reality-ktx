package org.givashot.tunnel.vless

import org.givashot.tls.ext.EMPTY_BUFFER
import org.givashot.tunnel.vless.const.VLESS_FLOW_XTLS_RPRX_VISION
import java.nio.ByteBuffer

/**
 * The decoded addons of a VLESS request header, mirroring Xray's `Addons` protobuf message.
 *
 * @property flow the flow name, empty when the client requests none, for example [VLESS_FLOW_XTLS_RPRX_VISION].
 * @property seed the opaque seed bytes, empty when absent. Preserved as sent and not interpreted.
 */
class VlessAddons(
    val flow: String = "",
    val seed: ByteBuffer = EMPTY_BUFFER,
) {

    val isVision: Boolean get() = flow == VLESS_FLOW_XTLS_RPRX_VISION

    override fun toString(): String {
        return "VlessAddons(flow='$flow', seed=$seed)"
    }

    companion object {
        val EMPTY = VlessAddons()
    }
}
