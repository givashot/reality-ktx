package org.givashot.reality.service

const val TRAFFIC_EVENT_KEY_CONN_NUM = "TRAFFIC_EVENT_KEY_CONN_NUM"
const val TRAFFIC_EVENT_KEY_UUID = "TRAFFIC_EVENT_KEY_UUID"
const val TRAFFIC_EVENT_KEY_TARGET = "TRAFFIC_EVENT_KEY_TARGET"
const val TRAFFIC_EVENT_KEY_INBOUND_BYTES = "TRAFFIC_EVENT_KEY_INBOUND_BYTES"
const val TRAFFIC_EVENT_KEY_OUTBOUND_BYTES = "TRAFFIC_EVENT_KEY_OUTBOUND_BYTES"

interface UserPanelService<T> {
    fun resolveProxyPolicy(param: T): ProxyPolicy
    fun asyncDataTrafficEvent(mapApplyBlock: MutableMap<String, Any>.() -> Unit)
}

sealed interface ProxyPolicy {
    data object Free : ProxyPolicy

    /**
     * Limited proxy policy
     *
     * @property inboundLimit the inbound limit, unit bytes/s
     * @property outboundLimit the outbound limit, unit bytes/s
     */
    data class Limited(val inboundLimit: Long, val outboundLimit: Long) : ProxyPolicy
    data object Blocked : ProxyPolicy
}