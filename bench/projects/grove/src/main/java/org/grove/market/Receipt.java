package org.grove.market;

import java.time.Instant;
import java.util.UUID;

public record Receipt(
    UUID number,
    UUID buyer,
    String billingEmail,
    String item,
    int units,
    int creditsSpent,
    Instant posted
) {
    public Summary summary() {
        return new Summary(number, item, units, creditsSpent);
    }

    public record Summary(UUID number, String item, int units, int total) {}
}
