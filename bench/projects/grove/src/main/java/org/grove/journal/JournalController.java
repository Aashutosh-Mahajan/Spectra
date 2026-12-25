package org.grove.journal;

import java.security.Principal;
import java.util.List;
import java.util.UUID;
import org.grove.members.Access;
import org.grove.members.Member;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/journal")
public class JournalController {
    private final Access access;
    private final Notebook notebook;

    public JournalController(Access access, Notebook notebook) {
        this.access = access;
        this.notebook = notebook;
    }

    @PostMapping
    public FieldNote save(Principal principal, @RequestBody Observation draft) {
        Member author = access.signedIn(principal);
        return notebook.write(author.id(), draft.crop(), draft.text());
    }

    @PutMapping("/{id}/publish")
    public FieldNote share(Principal principal, @PathVariable UUID id) {
        Member author = access.signedIn(principal);
        access.requireOwner(author, notebook.find(id).writer());
        return notebook.publish(id);
    }

    @GetMapping("/mine")
    public List<FieldNote> browse(Principal principal, @RequestParam String crop) {
        Member author = access.signedIn(principal);
        String filter = "writer=" + author.id() + "&crop=" + crop;
        return notebook.query(filter);
    }

    @GetMapping("/board")
    public List<FieldNote> board(@RequestParam(defaultValue = "") String q) {
        return notebook.publicSearch(q);
    }

    public record Observation(String crop, String text) {}
}
