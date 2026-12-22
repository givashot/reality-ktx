package org.givashot.utils.concurrent

import java.util.concurrent.*
import java.util.concurrent.atomic.AtomicInteger

val globalIoExecutor by lazy {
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
    ThreadPoolExecutor(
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