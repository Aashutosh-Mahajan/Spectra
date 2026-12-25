package org.grove.members;

import java.util.Objects;
import java.util.UUID;

public record Member(UUID id, String displayName, String email, Role role) {
    public enum Role {
        GROWER, STEWARD, MANAGER
    }

    public Member {
        Objects.requireNonNull(id);
        Objects.requireNonNull(role);
        displayName = displayName.strip();
        email = email.strip();
        if (displayName.isEmpty() || !email.contains("@")) {
            throw new IllegalArgumentException("Incomplete member details");
        }
    }

    public Badge badge() {
        return new Badge(id, displayName);
    }

    public Member promotedTo(Role newRole) {
        return new Member(id, displayName, email, newRole);
    }

    public record Badge(UUID id, String name) {}
}
