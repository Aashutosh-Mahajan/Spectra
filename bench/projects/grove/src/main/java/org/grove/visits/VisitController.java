package org.grove.visits;

import java.security.Principal;
import java.time.LocalDate;
import java.util.List;
import java.util.UUID;
import org.grove.members.Access;
import org.grove.members.Member;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/visits")
public class VisitController {
    private final Access access;
    private final CalendarBook calendar;
    private final BookingDesk desk;

    public VisitController(Access access, CalendarBook calendar, BookingDesk desk) {
        this.access = access;
        this.calendar = calendar;
        this.desk = desk;
    }

    @GetMapping("/calendar")
    public List<Workshop.Listing> upcoming() {
        return calendar.upcoming(LocalDate.now());
    }

    @PostMapping("/calendar/{id}")
    public Reservation.Ticket book(
        Principal principal,
        @PathVariable UUID id,
        @RequestBody Request request
    ) {
        Member member = access.signedIn(principal);
        return desk.reserve(member, id, request.notes());
    }

    @GetMapping
    public List<Reservation.Ticket> mine(Principal principal) {
        return calendar.forMember(access.signedIn(principal).id());
    }

    @GetMapping("/{reference}")
    public Reservation details(Principal principal, @PathVariable UUID reference) {
        access.signedIn(principal);
        return calendar.find(reference);
    }

    @DeleteMapping("/{reference}")
    public void withdraw(Principal principal, @PathVariable UUID reference) {
        Reservation entry = calendar.find(reference);
        access.requireOwner(access.signedIn(principal), entry.owner());
        calendar.cancel(entry.reference());
    }

    public record Request(String notes) {}
}
