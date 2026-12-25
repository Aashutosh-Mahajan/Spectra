package org.grove.journal;

import java.time.LocalDate;
import java.util.Locale;
import java.util.UUID;

public record FieldNote(
    UUID id,
    UUID writer,
    LocalDate day,
    String crop,
    String observation,
    boolean published
) {
    public FieldNote {
        crop = crop.strip();
        observation = observation.strip();
        if (crop.isEmpty() || crop.length() > 70) {
            throw new IllegalArgumentException("Check crop name");
        }
        if (observation.isEmpty() || observation.length() > 2000) {
            throw new IllegalArgumentException("Check observation length");
        }
    }

    public boolean mentions(String phrase) {
        String text = (crop + " " + observation).toLowerCase(Locale.ROOT);
        return text.contains(phrase.toLowerCase(Locale.ROOT));
    }

    public FieldNote publish() {
        return new FieldNote(id, writer, day, crop, observation, true);
    }
}
