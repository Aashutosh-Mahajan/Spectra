package org.grove.visits;

import java.time.LocalDate;
import java.util.Objects;
import java.util.UUID;

public record Workshop(UUID id, String title, LocalDate date, int places) {
    public Workshop {
        Objects.requireNonNull(id);
        Objects.requireNonNull(date);
        title = title.strip();
        if (title.isEmpty() || places < 1 || places > 40) {
            throw new IllegalArgumentException("Check session details");
        }
    }

    public void checkOpen(LocalDate today) {
        if (date.isBefore(today)) {
            throw new IllegalStateException("Session has ended");
        }
    }

    public record Listing(Workshop workshop, int remaining) {
        public boolean full() {
            return remaining <= 0;
        }
    }
}
