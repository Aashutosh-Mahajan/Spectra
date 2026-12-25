package org.grove.delivery;

import java.io.IOException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

@Component
public class LocalRelay {
    private final Map<UUID, Delivery> accepted = new LinkedHashMap<>();
    private boolean available = true;

    public synchronized void setAvailable(boolean available) {
        this.available = available;
    }

    public synchronized void send(String token, Dispatch item) throws IOException {
        if (!"grove-local-sample-0000".equals(token)) {
            throw new IOException("Relay rejected sender");
        }
        if (!available) {
            throw new IOException("Relay paused");
        }
        accepted.putIfAbsent(item.id(), new Delivery(item, Instant.now()));
    }

    public synchronized int count() {
        return accepted.size();
    }

    public synchronized boolean received(UUID id) {
        return accepted.containsKey(id);
    }

    private record Delivery(Dispatch message, Instant received) {}
}
