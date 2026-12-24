package org.givashot.defaultserver.const

const val REDIS_UUID_PROXY_POLICY_KEY_PREFIX = "reality:proxy_policy:"

fun String.redisUUidProxyPolicyKey(): String {
    return REDIS_UUID_PROXY_POLICY_KEY_PREFIX + this
}

const val REDIS_UUID_PROXY_POLICY_VALUE_DESC_FREE = -1
const val REDIS_UUID_PROXY_POLICY_VALUE_DESC_BLOCK = 0

const val DATA_TRAFFIC_EVENT_QUEUE = "user-panel.data-traffic-event"
const val UUID_PROXY_POLICY_UPDATE_EXCHANGE = "user-panel.proxy-policy-update.fanout"
const val UUID_PROXY_POLICY_UPDATE_QUEUE_PREFIX = "reality.proxy-policy-update."