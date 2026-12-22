package org.givashot.utils.concurrent

import java.util.*
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor

class ExecutorsLinkedBlockingQueue : LinkedBlockingQueue<Runnable> {

    constructor() : super()
    constructor(capacity: Int) : super(capacity)
    constructor(c: Collection<Runnable>) : super(c)

    lateinit var executor: ThreadPoolExecutor

    override fun offer(e: Runnable): Boolean {
        Objects.requireNonNull(executor, "init executor first")
        return if (executor.poolSize < executor.maximumPoolSize
            && executor.activeCount == executor.poolSize
        ) {
            // if executor's pool size < max size
            // and all thread are executing
            // we reject queue task for make executors add more workers to handle the task
            false
        } else super.offer(e)
    }
}