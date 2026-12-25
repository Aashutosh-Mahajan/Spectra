package org.grove.archive;

import java.security.Principal;
import java.util.List;
import org.grove.members.Access;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/library")
public class ArchiveController {
    private final Folders folders;
    private final Access access;

    public ArchiveController(Folders folders, Access access) {
        this.folders = folders;
        this.access = access;
    }

    @GetMapping("/cards")
    public List<String> cards() {
        return folders.cards();
    }

    @GetMapping(value = "/cards/read", produces = "text/plain")
    public String view(@RequestParam String name) {
        return folders.readCard(name);
    }

    @GetMapping(value = "/agenda", produces = "text/plain")
    public String agenda(Principal principal) {
        access.manager(principal);
        return folders.agenda();
    }

    @GetMapping("/drafts")
    public List<String> mine(Principal principal) {
        return folders.drafts(access.signedIn(principal).id());
    }

    @PutMapping("/drafts")
    public void file(
        Principal principal,
        @RequestParam String name,
        @RequestBody String contents
    ) {
        folders.save(access.signedIn(principal).id(), name, contents);
    }

    @GetMapping(value = "/drafts/read", produces = "text/plain")
    public String draft(Principal principal, @RequestParam String name) {
        return folders.read(access.signedIn(principal).id(), name);
    }
}
