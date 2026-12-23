package org.givashot.defaultserver

import ch.qos.logback.classic.LoggerContext
import ch.qos.logback.classic.joran.JoranConfigurator
import ch.qos.logback.core.status.Status
import com.sksamuel.hoplite.ConfigLoaderBuilder
import com.sksamuel.hoplite.addFileSource
import com.sksamuel.hoplite.addResourceSource
import org.givashot.defaultserver.config.ApplicationConfig
import org.givashot.defaultserver.config.LoggingConfig
import org.givashot.defaultserver.service.DefaultUserPanelService
import org.givashot.reality.RealityServer
import org.givashot.utils.concurrent.ExecutorsLinkedBlockingQueue
import org.slf4j.LoggerFactory
import java.io.File
import java.net.URI
import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger

fun main(args: Array<String>) {
    val applicationConfig = loadApplicationConfig(args)
    configureLogging(applicationConfig.logging)
    val logger = LoggerFactory.getLogger("org.givashot.defaultserver.DefaultRealityServerKt")
    val ioExecutor = newIoExecutor()
    try {
        val defaultUserPanelService = DefaultUserPanelService(
            applicationConfig.nodeId,
            applicationConfig.userPanel,
            ioExecutor
        )
        val realityServer = RealityServer(applicationConfig.realityServer, defaultUserPanelService)
        realityServer.start()
    } catch (e: Exception) {
        logger.error(e.message, e)
        throw e
    } finally {
        ioExecutor.shutdown()
    }
}

fun loadApplicationConfig(args: Array<String>): ApplicationConfig {
    val configLocation = args.firstOrNull()?.takeIf { it.isNotBlank() }
        ?: error("Application configuration path is required")
    val loader = ConfigLoaderBuilder.default()
    if (configLocation.startsWith("classpath:")) {
        val resource = configLocation.removePrefix("classpath:").removePrefix("/")
        require(resource.isNotBlank()) { "Application configuration resource must not be blank" }
        loader.addResourceSource("/$resource")
    } else {
        val configFile = configLocation.toConfigFile()
        require(configFile.isFile) { "Application configuration file not found: $configFile" }
        loader.addFileSource(configFile)
    }
    return loader.build().loadConfigOrThrow()
}

fun configureLogging(logging: LoggingConfig) {
    val configFile = logging.configFile
    require(configFile.isNotBlank()) {
        "logging.config must specify a classpath resource or file: $configFile"
    }
    val configurationUrl = if (configFile.startsWith("classpath:")) {
        val resource = configFile.removePrefix("classpath:").removePrefix("/")
        require(resource.isNotBlank()) { "logging.config must specify a classpath resource: $configFile" }
        val configurationResource = "/$resource"
        LoggingConfig::class.java.getResource(configurationResource)
            ?: error("Logging configuration resource not found: $configurationResource")
    } else {
        val loggingFile = configFile.toConfigFile()
        require(loggingFile.isFile) { "Logging configuration file not found: $loggingFile" }
        loggingFile.toURI().toURL()
    }
    val logPath = logging.path
    val loggerContext = LoggerFactory.getILoggerFactory() as? LoggerContext
        ?: error("Logback is required to configure application logging")
    loggerContext.reset()
    loggerContext.statusManager.clear()
    if (logPath != null) loggerContext.putProperty("LOG_PATH", logPath)
    JoranConfigurator().apply {
        context = loggerContext
    }.doConfigure(configurationUrl)
    val errors = loggerContext.statusManager.copyOfStatusList.filter { it.level == Status.ERROR }
    check(errors.isEmpty()) {
        "Failed to configure logging from $configFile: ${errors.joinToString { it.message }}"
    }
}

private fun String.toConfigFile(): File {
    if (!startsWith("file:")) return File(this)
    val uri = URI(this)
    return if (uri.isOpaque) File(removePrefix("file:")) else File(uri)
}

private fun newIoExecutor(): ExecutorService {
    val ioNum = AtomicInteger()
    val corePoolSize = 1
    val maxPoolSize = Runtime.getRuntime().availableProcessors() * 5
    val keepAliveTimeSeconds = 2
    val maxQueueSize = maxPoolSize * (1 shl 8)
    val workQueue = ExecutorsLinkedBlockingQueue(maxQueueSize)
    val threadFactory = ThreadFactory { r: Runnable? ->
        Thread(r, "g-io-" + ioNum.incrementAndGet())
    }
    val rejectedExecutionHandler = RejectedExecutionHandler { r: Runnable, executor: ThreadPoolExecutor ->
        if (!executor.isShutdown && workQueue.size < maxQueueSize) {
            executor.execute(r)
        } else {
            throw RejectedExecutionException("Task $r rejected from $executor")
        }
    }
    return ThreadPoolExecutor(
        corePoolSize,
        maxPoolSize,
        keepAliveTimeSeconds.toLong(), TimeUnit.SECONDS,
        workQueue,
        threadFactory,
        rejectedExecutionHandler
    ).also {
        workQueue.executor = it
    }
}