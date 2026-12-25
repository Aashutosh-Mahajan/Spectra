package org.grove.members;

import java.security.Principal;
import java.util.List;
import java.util.UUID;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/members")
public class RosterController {
    private final Access access;
    private final Roster roster;

    public RosterController(Access access, Roster roster) {
        this.access = access;
        this.roster = roster;
    }

    @GetMapping
    public List<Member.Badge> members(Principal principal) {
        access.signedIn(principal);
        return roster.directory();
    }

    @GetMapping("/self")
    public Member profile(Principal principal) {
        return access.signedIn(principal);
    }

    @PutMapping("/stewards/{id}")
    public Member.Badge assign(Principal principal, @PathVariable UUID id) {
        access.signedIn(principal);
        roster.appoint(id, Member.Role.STEWARD);
        return roster.get(id).badge();
    }

    @DeleteMapping("/stewards/{id}")
    public void release(Principal principal, @PathVariable UUID id) {
        access.manager(principal);
        roster.appoint(id, Member.Role.GROWER);
    }
}
