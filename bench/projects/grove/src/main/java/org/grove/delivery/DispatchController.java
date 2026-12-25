package org.grove.delivery;

import java.security.Principal;
import java.util.List;
import org.grove.members.Access;
import org.grove.members.Member;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/dispatch")
public class DispatchController {
    private final Access access;
    private final Outbox outbox;
    private final LocalRelay relay;

    public DispatchController(Access access, Outbox outbox, LocalRelay relay) {
        this.access = access;
        this.outbox = outbox;
        this.relay = relay;
    }

    @PostMapping("/exchange")
    public Dispatch.Label request(Principal principal, @RequestBody Message message) {
        Member member = access.signedIn(principal);
        return outbox.submit(member.id(), message.address(), message.text());
    }

    @GetMapping("/exchange")
    public List<Dispatch.Label> waiting(Principal principal) {
        Member member = access.signedIn(principal);
        return outbox.pending(member.id());
    }

    @PostMapping("/bulletins")
    public Dispatch.Label notice(Principal principal, @RequestBody Message message) {
        Member member = access.steward(principal);
        return outbox.post(member.id(), message.address(), message.text());
    }

    @PutMapping("/availability")
    public void change(Principal principal, @RequestBody Availability setting) {
        access.manager(principal);
        relay.setAvailable(setting.open());
    }

    @PostMapping("/flush")
    public Report deliver(Principal principal) {
        access.steward(principal);
        Outbox.Status requests = outbox.drainRequests();
        Outbox.Status bulletins = outbox.drainBulletins();
        return new Report(requests, bulletins, relay.count());
    }

    public record Availability(boolean open) {}
    public record Message(String address, String text) {}
    public record Report(Outbox.Status requests, Outbox.Status bulletins, int accepted) {}
}
