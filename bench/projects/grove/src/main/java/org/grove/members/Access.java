package org.grove.members;

import java.security.Principal;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import static org.springframework.http.HttpStatus.FORBIDDEN;
import static org.springframework.http.HttpStatus.UNAUTHORIZED;

@Service
public class Access {
    private final Roster roster;

    public Access(Roster roster) {
        this.roster = roster;
    }

    public Member signedIn(Principal principal) {
        if (principal == null) {
            throw new ResponseStatusException(UNAUTHORIZED);
        }
        return roster.get(UUID.fromString(principal.getName()));
    }

    public Member steward(Principal principal) {
        Member actor = signedIn(principal);
        if (actor.role() == Member.Role.GROWER) {
            throw new ResponseStatusException(FORBIDDEN);
        }
        return actor;
    }

    public Member manager(Principal principal) {
        Member actor = signedIn(principal);
        if (actor.role() != Member.Role.MANAGER) {
            throw new ResponseStatusException(FORBIDDEN);
        }
        return actor;
    }

    public void requireOwner(Member actor, UUID id) {
        if (!actor.id().equals(id)) {
            throw new ResponseStatusException(FORBIDDEN);
        }
    }
}
