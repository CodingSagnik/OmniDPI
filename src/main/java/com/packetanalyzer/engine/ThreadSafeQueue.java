package com.packetanalyzer.engine;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * Bounded thread-safe queue used for inter-thread packet passing.
 * Mirrors the C++ ThreadSafeQueue<T> template class.
 *
 * Uses Java's ArrayBlockingQueue (already bounded + thread-safe) for
 * blocking push/pop, and a volatile shutdown flag with a poison-pill
 * sentinel to wake sleeping threads (reproduces the C++ condition_variable
 * logic).
 */
public class ThreadSafeQueue<T> {

    private final BlockingQueue<Object> queue; // stores T OR POISON_PILL
    private final int maxSize;
    private volatile boolean shutdown = false;

    @SuppressWarnings("rawtypes")
    private static final Object POISON_PILL = new Object();

    public ThreadSafeQueue(int maxSize) {
        this.maxSize = maxSize;
        this.queue = new ArrayBlockingQueue<>(maxSize + 1); // +1 for poison pill
    }

    public ThreadSafeQueue() {
        this(10_000);
    }

    /**
     * Push an item (blocks if queue is full).
     * Mirrors C++ push() which waits on not_full_.
     */
    public void push(T item) {
        if (shutdown)
            return;
        try {
            // Keep trying until we insert or shutdown
            while (!shutdown) {
                if (queue.offer(item, 50, TimeUnit.MILLISECONDS))
                    return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Non-blocking push. Returns false if queue is full.
     * Mirrors C++ tryPush().
     */
    public boolean tryPush(T item) {
        if (shutdown)
            return false;
        return queue.offer(item);
    }

    /**
     * Pop with timeout (milliseconds). Returns null on timeout or shutdown.
     * Mirrors C++ popWithTimeout().
     */
    @SuppressWarnings("unchecked")
    public T popWithTimeout(long timeoutMs) {
        if (shutdown && queue.isEmpty())
            return null;
        try {
            Object item = queue.poll(timeoutMs, TimeUnit.MILLISECONDS);
            if (item == POISON_PILL || item == null)
                return null;
            return (T) item;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    /**
     * Blocking pop. Returns null only on shutdown.
     * Mirrors C++ pop().
     */
    @SuppressWarnings("unchecked")
    public T pop() {
        while (!shutdown || !queue.isEmpty()) {
            T item = popWithTimeout(100);
            if (item != null)
                return item;
        }
        return null;
    }

    /**
     * Signal all waiting threads to wake up and exit.
     * Mirrors C++ shutdown() which calls notify_all() on both CVs.
     */
    @SuppressWarnings("unchecked")
    public void shutdown() {
        shutdown = true;
        // Insert poison pills to wake any blocked pop() calls
        try {
            queue.offer(POISON_PILL, 0, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
        }
        try {
            queue.offer(POISON_PILL, 0, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
        }
    }

    public boolean isEmpty() {
        return queue.isEmpty();
    }

    public int size() {
        return queue.size();
    }

    public boolean isShutdown() {
        return shutdown;
    }
}
