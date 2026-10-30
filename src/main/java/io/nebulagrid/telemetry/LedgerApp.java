package io.nebulagrid.telemetry;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * NebulaGrid Telemetry - SolarFlare Ledger Service
 * Cloud-Native Container Checkpoint Forensics Blue Team Lab.
 */
public class LedgerApp {
    private final AtomicInteger seq = new AtomicInteger(2040);
    private final Deque<Map<String, Object>> ledgers = new ArrayDeque<>();

    public synchronized String createLedgerRecord(String title, String owner, String tag) {
        String safeTitle = (title == null || title.isBlank()) ? "Unassigned" : title;
        String safeOwner = (owner == null || owner.isBlank()) ? "scheduler" : owner;
        String safeTag = (tag == null || tag.isBlank()) ? "telemetry-batch" : tag.replaceAll("[^a-zA-Z0-9_-]", "");

        String id = "LDG-" + seq.incrementAndGet();
        int records = ThreadLocalRandom.current().nextInt(150, 1200);
        String created = Instant.now().toString();

        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("id", id);
        entry.put("title", safeTitle);
        entry.put("owner", safeOwner);
        entry.put("tag", safeTag);
        entry.put("state", "committed");
        entry.put("records", records);
        entry.put("created", created);

        if (ledgers.size() >= 64) {
            ledgers.removeFirst();
        }
        ledgers.addLast(entry);

        return String.format(
            "{\"id\":\"%s\",\"title\":\"%s\",\"owner\":\"%s\",\"tag\":\"%s\",\"state\":\"committed\",\"records\":%d,\"created\":\"%s\"}",
            id, safeTitle, safeOwner, safeTag, records, created
        );
    }

    public synchronized int getLedgerCount() {
        return ledgers.size();
    }
}
