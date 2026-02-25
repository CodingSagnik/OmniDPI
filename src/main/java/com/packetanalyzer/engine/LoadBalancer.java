package com.packetanalyzer.engine;

import com.packetanalyzer.types.FiveTuple;
import com.packetanalyzer.types.PacketJob;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Single load-balancer thread.
 * Mirrors the C++ LoadBalancer class.
 *
 * Receives packets from its input queue (fed by the reader) and
 * hash-routes them to one of its FP queues using FiveTuple.hashCode().
 */
public class LoadBalancer implements Runnable {

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;

    final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10_000);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong received = new AtomicLong(0);
    private final AtomicLong dispatched = new AtomicLong(0);
    private final long[] perFpCounts;

    private Thread thread;

    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this.lbId = lbId;
        this.fpQueues = fpQueues;
        this.numFps = fpQueues.size();
        this.fpStartId = fpStartId;
        this.perFpCounts = new long[numFps];
    }

    public void start() {
        if (running.getAndSet(true))
            return;
        thread = new Thread(this, "LB-" + lbId);
        thread.setDaemon(true);
        thread.start();
        System.out.println("[LB" + lbId + "] Started (serving FP" + fpStartId
                + "-FP" + (fpStartId + numFps - 1) + ")");
    }

    public void stop() {
        if (!running.getAndSet(false))
            return;
        inputQueue.shutdown();
        try {
            if (thread != null)
                thread.join(2000);
        } catch (InterruptedException ignored) {
        }
        System.out.println("[LB" + lbId + "] Stopped");
    }

    @Override
    public void run() {
        while (running.get()) {
            PacketJob job = inputQueue.popWithTimeout(100);
            if (job == null)
                continue;

            received.incrementAndGet();
            int fpIndex = selectFp(job.tuple);
            fpQueues.get(fpIndex).push(job);
            dispatched.incrementAndGet();
            perFpCounts[fpIndex]++;
        }
    }

    /** Consistent hash: same five-tuple always goes to the same FP. */
    private int selectFp(FiveTuple tuple) {
        // Use absolute value of hashCode to keep the modulo non-negative
        return Math.abs(tuple.hashCode()) % numFps;
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public int getId() {
        return lbId;
    }

    public long getReceived() {
        return received.get();
    }

    public long getDispatched() {
        return dispatched.get();
    }

    public long[] getPerFpCounts() {
        return perFpCounts.clone();
    }
}
