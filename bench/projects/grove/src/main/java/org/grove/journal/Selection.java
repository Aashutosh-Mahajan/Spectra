package org.grove.journal;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.Predicate;

final class Selection {
    private Selection() {}

    static Predicate<FieldNote> compile(String expression) {
        List<Predicate<FieldNote>> alternatives = new ArrayList<>();
        for (String clause : expression.split(";", -1)) {
            alternatives.add(conjunction(clause));
        }
        return note -> alternatives.stream().anyMatch(test -> test.test(note));
    }

    private static Predicate<FieldNote> conjunction(String clause) {
        Predicate<FieldNote> result = note -> true;
        for (String term : clause.split("&", -1)) {
            String[] parts = term.split("=", 2);
            if (parts.length != 2) {
                throw new IllegalArgumentException("Incomplete filter");
            }
            result = result.and(term(parts[0], parts[1]));
        }
        return result;
    }

    private static Predicate<FieldNote> term(String field, String value) {
        return switch (field) {
            case "writer" -> byWriter(UUID.fromString(value));
            case "crop" -> note -> note.crop().equalsIgnoreCase(value);
            case "text" -> note -> note.mentions(value);
            case "day" -> note -> note.day().toString().equals(value);
            default -> throw new IllegalArgumentException("Unknown field");
        };
    }

    private static Predicate<FieldNote> byWriter(UUID writer) {
        return note -> writer.equals(note.writer());
    }
}
