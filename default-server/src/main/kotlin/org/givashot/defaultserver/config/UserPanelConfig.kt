package org.givashot.defaultserver.config

data class UserPanelConfig(
    val redis: Redis,
    val mq: MQ
)

data class Redis(
    val url: String
)

data class MQ(
    val url: String
)
