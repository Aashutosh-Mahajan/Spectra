package org.grove.visits;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;
import org.grove.members.Member;
import org.springframework.stereotype.Service;

@Service
public class BookingDesk {
    private final CalendarBook calendar;

    public BookingDesk(CalendarBook calendar) {
        this.calendar = calendar;
    }

    public Reservation.Ticket reserve(Member member, UUID workshopId, String notes) {
        Workshop workshop = calendar.workshop(workshopId);
        workshop.checkOpen(LocalDate.now());
        if (calendar.remaining(workshopId) < 1) {
            throw new IllegalStateException("No places available");
        }
        Reservation entry = new Reservation(
            UUID.randomUUID(),
            member.id(),
            workshopId,
            member.email(),
            notes,
            Instant.now()
        );
        calendar.add(entry);
        return entry.ticket();
    }
}
