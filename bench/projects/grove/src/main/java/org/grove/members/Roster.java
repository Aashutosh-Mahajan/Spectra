package org.grove.members;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.UUID;
import org.springframework.stereotype.Repository;
import static org.grove.members.Member.Role;

@Repository
public class Roster {
    private final Map<UUID, Member> entries = new LinkedHashMap<>();

    public Roster() {
        enroll("Ana White", "ana@example.invalid", Role.MANAGER);
        enroll("Rory Dale", "rd@example.invalid", Role.STEWARD);
        enroll("Jo Weston", "jo@example.invalid", Role.GROWER);
        enroll("Asha Lane", "al@example.invalid", Role.GROWER);
    }

    private void enroll(String name, String email, Role role) {
        UUID id = UUID.randomUUID();
        entries.put(id, new Member(id, name, email, role));
    }

    public synchronized Member get(UUID id) {
        Member found = entries.get(id);
        if (found == null) {
            throw new NoSuchElementException("No matching membership");
        }
        return found;
    }

    public synchronized List<Member.Badge> directory() {
        return entries.values().stream()
            .map(Member::badge)
            .sorted(Comparator.comparing(Member.Badge::name))
            .toList();
    }

    public synchronized void appoint(UUID id, Role role) {
        Member member = get(id);
        if (member.role() == Role.MANAGER || role == Role.MANAGER) {
            throw new IllegalArgumentException("Board appointments require a meeting");
        }
        entries.put(id, member.promotedTo(role));
    }
}
