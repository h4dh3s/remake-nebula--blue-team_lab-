package io.nebulagrid.telemetry;

import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Safe Forensic Artifact Seeder for CRIU Checkpoint Training Labs ("SolarFlare").
 * Generates benign synthetic memory, thread, and unlinked ghost-file artifacts
 * so students can practice CRIU Protobuf and JVM heap forensics without live exploits.
 */
public class TelemetryAuditSimulator {
    public static final String EXERCISE_ID = "SOLARFLARE";
    public static final String UNIT_ID = "vanguard";
    public static final String NODE_ID = "collector-07";
    public static final String ENDPOINT_URL = "telemetry-pool.nebulagrid.internal:45555";
    public static final String AUTH_TOKEN = "NGT9xLm2Qp8vKr4Wz7Yc1Bn5Md3Fs6Hj8Ga2Te4Yu9Io1Pa7Sd3Fg5Hj8Kl2Zx9Cv4Bn6Mq1We3Rt5Yu";
    public static final String AUTH_SECRET = "s";

    public static String SESSION_BANNER;
    public static String ENDPOINT_CONFIG;
    public static RandomAccessFile HELD_LOCK_FD;

    public static void seedForensicState() throws Exception {
        // 1. Write Base64 marker file to /tmp/.nebula-cache/.sid
        File cacheDir = new File("/tmp/.nebula-cache");
        cacheDir.mkdirs();
        String markerPlain = "unit=" + UNIT_ID + ";exercise=" + EXERCISE_ID + ";node=" + NODE_ID;
        String markerB64 = Base64.getEncoder().encodeToString(markerPlain.getBytes(StandardCharsets.UTF_8)) + "\n";
        try (FileOutputStream fos = new FileOutputStream(new File(cacheDir, ".sid"))) {
            fos.write(markerB64.getBytes(StandardCharsets.UTF_8));
        }

        // 2. Build in-memory JSON configuration
        ENDPOINT_CONFIG = String.format(
            "{\"autosave\":true,\"worker\":{\"enabled\":true,\"threads\":60},\"streams\":[{\"protocol\":\"nebula-rpc\",\"url\":\"%s\",\"user\":\"%s\",\"pass\":\"%s\",\"node-id\":\"%s\",\"tls\":true}]}",
            ENDPOINT_URL, AUTH_TOKEN, AUTH_SECRET, NODE_ID
        );

        // 3. Create unlinked Ghost File (/tmp/.diag.lock) while retaining open FD in HELD_LOCK_FD
        File ghostFile = new File("/tmp/.diag.lock");
        HELD_LOCK_FD = new RandomAccessFile(ghostFile, "rw");
        String ghostPayload = "exercise=" + EXERCISE_ID + "\nunit=" + UNIT_ID + "\nnode=" + NODE_ID + "\n";
        HELD_LOCK_FD.write(ghostPayload.getBytes(StandardCharsets.UTF_8));
        ghostFile.delete();

        SESSION_BANNER = "[nebula-agent] profile loaded from /tmp/.diag.lock; endpoint=" + ENDPOINT_URL + " node=" + NODE_ID;

        // 4. Spawn masqueraded daemon thread ("G1 Conc#9") for thread forensics practice
        Thread worker = new Thread(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                try {
                    Thread.sleep(30000L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }, "G1 Conc#9");
        worker.setDaemon(true);
        worker.start();
    }
}
