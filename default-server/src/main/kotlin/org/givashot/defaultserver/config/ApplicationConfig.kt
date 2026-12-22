package org.givashot.defaultserver.config

import org.givashot.reality.config.RealityServerConfig

data class ApplicationConfig(
    val nodeId: String,
    val realityServer: RealityServerConfig,
    val logging: LoggingConfig,
    val userPanel: UserPanelConfig
)