package org.grove.delivery;

import java.net.URI;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

public record Dispatch(UUID id, UUID sender, URI target, String body, Instant queued) {
    public Dispatch {
        Objects.requireNonNull(id);
        Objects.requireNonNull(sender);
        Objects.requireNonNull(target);
        body = body.strip();
        if (body.isEmpty() || body.length() > 2400) {
            throw new IllegalArgumentException("Check message length");
        }
    }

    public static Dispatch create(UUID sender, URI target, String text) {
        return new Dispatch(UUID.randomUUID(), sender, target, text, Instant.now());
    }

    public Label label() {
        return new Label(id, target.getHost(), queued);
    }

    public record Label(UUID id, String destination, Instant queued) {}
}
