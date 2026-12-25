package org.grove.archive;

import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class Folders {
    private static final Path CARDS = Path.of("library", "cards");
    private static final Path OFFICE = Path.of("library", "office");
    private static final Path DRAFTS = Path.of("library", "drafts");
    private final Cabinet cabinet;

    public Folders(Cabinet cabinet) {
        this.cabinet = cabinet;
    }

    public List<String> cards() {
        return cabinet.list(CARDS);
    }

    public String readCard(String name) {
        if (!name.endsWith(".txt")) {
            throw new IllegalArgumentException("Choose a text card");
        }
        return cabinet.load(CARDS.resolve(name));
    }

    public String agenda() {
        return cabinet.load(OFFICE.resolve("planning.txt"));
    }

    public List<String> drafts(UUID member) {
        return cabinet.list(home(member));
    }

    public void save(UUID member, String name, String contents) {
        if (contents.isBlank() || contents.length() > 4000) {
            throw new IllegalArgumentException("Check draft length");
        }
        cabinet.store(draftPath(member, name), contents);
    }

    public String read(UUID member, String name) {
        return cabinet.load(draftPath(member, name));
    }

    private static Path home(UUID member) {
        return DRAFTS.resolve(member.toString());
    }

    private static Path draftPath(UUID member, String name) {
        Path root = home(member);
        Path result = root.resolve(name).normalize();
        if (!name.endsWith(".txt") || !root.equals(result.getParent())) {
            throw new IllegalArgumentException("Choose a file in your folder");
        }
        return result;
    }
}
