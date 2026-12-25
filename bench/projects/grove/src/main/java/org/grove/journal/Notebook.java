package org.grove.journal;

import java.time.LocalDate;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Predicate;
import org.springframework.stereotype.Repository;

@Repository
public class Notebook {
    private static final Comparator<FieldNote> BY_DATE =
        Comparator.comparing(FieldNote::day).reversed().thenComparing(FieldNote::id);

    private final Map<UUID, FieldNote> notes = new ConcurrentHashMap<>();

    public FieldNote write(UUID author, String crop, String text) {
        FieldNote entry = new FieldNote(
            UUID.randomUUID(), author, LocalDate.now(), crop, text, false
        );
        notes.put(entry.id(), entry);
        return entry;
    }

    public FieldNote find(UUID id) {
        FieldNote entry = notes.get(id);
        if (entry == null) {
            throw new NoSuchElementException("Unknown entry");
        }
        return entry;
    }

    public FieldNote publish(UUID id) {
        return notes.computeIfPresent(id, (key, value) -> value.publish());
    }

    public List<FieldNote> query(String expression) {
        return select(Selection.compile(expression));
    }

    public List<FieldNote> publicSearch(String text) {
        return select(note -> note.published() && note.mentions(text));
    }

    private List<FieldNote> select(Predicate<FieldNote> matches) {
        return notes.values().stream()
            .filter(matches)
            .sorted(BY_DATE)
            .limit(50)
            .toList();
    }
}
