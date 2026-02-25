package com.packetanalyzer.engine;

import com.packetanalyzer.types.FiveTuple;
import com.packetanalyzer.types.PacketJob;

import java.util.ArrayList;
import java.util.List;

/**
 * Creates and manages N load-balancer threads.
 * Mirrors the C++ LBManager class.
 */
public class LBManager {

    private final List<LoadBalancer> lbs = new ArrayList<>();
    private final int fpsPerLb;

    public LBManager(int numLbs, int fpsPerLb, List<ThreadSafeQueue<PacketJob>> fpQueues) {
        this.fpsPerLb = fpsPerLb;
        for (int lbId = 0; lbId < numLbs; lbId++) {
            int fpStart = lbId * fpsPerLb;
            List<ThreadSafeQueue<PacketJob>> lbFpQueues = fpQueues.subList(fpStart, fpStart + fpsPerLb);
            lbs.add(new LoadBalancer(lbId, lbFpQueues, fpStart));
        }
        System.out.println("[LBManager] Created " + numLbs + " load balancers, " + fpsPerLb + " FPs each");
    }

    public void startAll() {
        lbs.forEach(LoadBalancer::start);
    }

    public void stopAll() {
        lbs.forEach(LoadBalancer::stop);
    }

    /**
     * Select the LB for a given packet (first level hash).
     * Mirrors C++ LBManager::getLBForPacket().
     */
    public LoadBalancer getLBForPacket(FiveTuple tuple) {
        int idx = Math.abs(tuple.hashCode()) % lbs.size();
        return lbs.get(idx);
    }

    public LoadBalancer getLB(int id) {
        return lbs.get(id);
    }

    public int getNumLbs() {
        return lbs.size();
    }

    public record AggregatedStats(long totalReceived, long totalDispatched) {
    }

    public AggregatedStats getAggregatedStats() {
        long received = 0, dispatched = 0;
        for (LoadBalancer lb : lbs) {
            received += lb.getReceived();
            dispatched += lb.getDispatched();
        }
        return new AggregatedStats(received, dispatched);
    }
}
