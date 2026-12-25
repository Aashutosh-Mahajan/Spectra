package org.grove.archive;

import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Repository;

@Repository
public class Cabinet {
    private final Map<Path, String> pages = new ConcurrentHashMap<>();

    public Cabinet() {
        store(Path.of("library", "cards", "mulch.txt"),
            "Lay straw between rows before the first frost.");
        store(Path.of("library", "cards", "mint.txt"),
            "Keep mint in a separate container.");
        store(Path.of("library", "office", "planning.txt"),
            "Closed meeting. Discuss proposed changes to membership dues.");
    }

    public void store(Path file, String contents) {
        pages.put(file.normalize(), contents);
    }

    public String load(Path file) {
        String contents = pages.get(file.normalize());
        if (contents == null) {
            throw new NoSuchElementException("No page with that name");
        }
        return contents;
    }

    public List<String> list(Path folder) {
        return pages.keySet().stream()
            .filter(path -> folder.equals(path.getParent()))
            .map(path -> path.getFileName().toString())
            .sorted(Comparator.naturalOrder())
            .toList();
    }
}
