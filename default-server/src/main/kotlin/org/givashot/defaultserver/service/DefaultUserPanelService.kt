package org.givashot.defaultserver.service

import com.fasterxml.jackson.databind.ObjectMapper
import com.github.benmanes.caffeine.cache.Caffeine
import com.rabbitmq.client.Channel
import com.rabbitmq.client.Connection
import com.rabbitmq.client.ConnectionFactory
import io.lettuce.core.RedisClient
import io.lettuce.core.api.StatefulRedisConnection
import org.givashot.defaultserver.config.UserPanelConfig
import org.givashot.defaultserver.const.*
import org.givashot.reality.service.ProxyPolicy
import org.givashot.reality.service.UserPanelService
import org.slf4j.LoggerFactory
import java.util.concurrent.ExecutorService

class DefaultUserPanelService(
    private val nodeId: String,
    private val config: UserPanelConfig,
    private val ioExecutor: ExecutorService,
) : UserPanelService<String>, AutoCloseable {

    private val logger = LoggerFactory.getLogger(DefaultUserPanelService::class.java)
    private val objectMapper = ObjectMapper()

    private val uuidPolicyMap = Caffeine.newBuilder()
        .build<String, ProxyPolicy>()

    private val redisClient = RedisClient.create(config.redis.url)
    private val redisConnection: StatefulRedisConnection<String, String> = redisClient.connect()
    private val mqConnection: Connection = ConnectionFactory().apply {
        setUri(config.mq.url)
        setSharedExecutor(ioExecutor)
    }.newConnection()
    private val publisherChannel: Channel = mqConnection.createChannel()
    private val consumerChannel: Channel = mqConnection.createChannel()

    // 64 KiB/s
    private val proxyPolicyWhenInit = ProxyPolicy.Limited(1 shl 16, 1 shl 16)

    private val tlsTrafficEventMap = ThreadLocal.withInitial {
        mutableMapOf<String, Any>()
    }

    init {
        publisherChannel.queueDeclare(DATA_TRAFFIC_EVENT_QUEUE, true, false, false, null)
        registerUuidPolicyUpdateListener()
    }

    override fun resolveProxyPolicy(param: String): ProxyPolicy {
        return uuidPolicyMap.get(param) {
            param.asyncQueryPolicy()
            proxyPolicyWhenInit
        }
    }

    override fun asyncDataTrafficEvent(mapApplyBlock: MutableMap<String, Any>.() -> Unit) {
        ioExecutor.execute {
            val event = tlsTrafficEventMap.get().apply {
                mapApplyBlock()
            }
            runCatching {
                val payload = objectMapper.writeValueAsBytes(event)
                synchronized(publisherChannel) {
                    publisherChannel.basicPublish("", DATA_TRAFFIC_EVENT_QUEUE, null, payload)
                }
                logger.atDebug().log { "traffic event: $event" }
            }.onFailure { error ->
                logger.warn("Failed to publish traffic event", error)
            }
        }
    }

    private fun String.asyncQueryPolicy() {
        ioExecutor.execute {
            runCatching {
                val value = redisConnection.sync().get(redisUUidProxyPolicyKey())
                logger.atDebug().log { "async query proxy policy with $this, result = $value" }
                val policy = value?.toLongOrNull()?.toProxyPolicy() ?: ProxyPolicy.Blocked
                uuidPolicyMap.put(this, policy)
            }.onFailure { error ->
                logger.warn("Failed to query Redis policy for UUID {}", this, error)
            }
        }
    }

    /**
     * receive uuid proxy policy update message from mq
     */
    private fun registerUuidPolicyUpdateListener() {
        consumerChannel.exchangeDeclare(UUID_PROXY_POLICY_UPDATE_EXCHANGE, "fanout", true)
        val queueName = UUID_PROXY_POLICY_UPDATE_QUEUE_PREFIX + nodeId
        consumerChannel.queueDeclare(queueName, false, true, false, null)
        consumerChannel.queueBind(queueName, UUID_PROXY_POLICY_UPDATE_EXCHANGE, "")
        consumerChannel.basicConsume(
            queueName,
            true,
            { _, delivery ->
                runCatching {
                    val message = objectMapper.readTree(delivery.body)
                    logger.atDebug().log { "receive uuid policy update message: $message" }
                    val uuid = message.get("uuid")?.takeIf { it.isTextual }?.asText()
                        ?: error("Missing uuid in policy update")
                    val value = message.get("value")?.takeIf { it.isIntegralNumber }?.longValue()
                        ?: error("Missing numeric value in policy update")
                    uuidPolicyMap.put(uuid, value.toProxyPolicy())
                }.onFailure { error ->
                    logger.warn("Failed to process UUID policy update", error)
                }
            },
            { consumerTag -> logger.info("UUID policy update consumer cancelled: {}", consumerTag) }
        )
    }

    private fun Long.toProxyPolicy(): ProxyPolicy = when {
        this == REDIS_UUID_PROXY_POLICY_VALUE_DESC_FREE.toLong() -> ProxyPolicy.Free
        this == REDIS_UUID_PROXY_POLICY_VALUE_DESC_BLOCK.toLong() -> ProxyPolicy.Blocked
        this > 0 -> ProxyPolicy.Limited(this, this)
        else -> ProxyPolicy.Blocked
    }

    override fun close() {
        runCatching { consumerChannel.close() }.onFailure {
            logger.warn(
                "Failed to close RabbitMQ consumer channel",
                it
            )
        }
        runCatching { publisherChannel.close() }.onFailure {
            logger.warn(
                "Failed to close RabbitMQ publisher channel",
                it
            )
        }
        runCatching { mqConnection.close() }.onFailure { logger.warn("Failed to close RabbitMQ connection", it) }
        runCatching { redisConnection.close() }.onFailure { logger.warn("Failed to close Redis connection", it) }
        runCatching { redisClient.shutdown() }.onFailure { logger.warn("Failed to shut down Redis client", it) }
    }

}