package org.grove.visits;

import java.time.Instant;
import java.util.UUID;

public record Reservation(
    UUID reference,
    UUID owner,
    UUID workshop,
    String contact,
    String accessNotes,
    Instant created
) {
    public Reservation {
        accessNotes = accessNotes == null ? "" : accessNotes.strip();
        if (accessNotes.length() > 400) {
            throw new IllegalArgumentException("Please shorten access notes");
        }
    }

    public Ticket ticket() {
        return new Ticket(reference, workshop, created);
    }

    public record Ticket(UUID reference, UUID workshop, Instant created) {}
}
