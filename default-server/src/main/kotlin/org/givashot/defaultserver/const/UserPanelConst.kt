package org.givashot.defaultserver.const

const val REDIS_UUID_PROXY_POLICY_KEY_PREFIX = "uuid-proxy-policy-"

fun String.redisUUidProxyPolicyKey(): String {
    return REDIS_UUID_PROXY_POLICY_KEY_PREFIX + this
}

const val REDIS_UUID_PROXY_POLICY_VALUE_DESC_FREE = -1
const val REDIS_UUID_PROXY_POLICY_VALUE_DESC_BLOCK = 0

const val TRAFFIC_EVENT_QUEUE = "traffic-event-queue"
const val UUID_PROXY_POLICY_UPDATE_EXCHANGE = "uuid-proxy-policy-update"
const val UUID_PROXY_POLICY_UPDATE_QUEUE_PREFIX = "uuid-proxy-policy-update-"