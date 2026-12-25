package org.grove.visits;

import java.time.LocalDate;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.UUID;
import org.springframework.stereotype.Repository;

@Repository
public class CalendarBook {
    private final Map<UUID, Workshop> sessions = new HashMap<>();
    private final Map<UUID, Reservation> reservations = new HashMap<>();

    public CalendarBook() {
        LocalDate today = LocalDate.now();
        schedule("Seed swapping", today.plusDays(2), 12);
        schedule("Root cuttings", today.plusDays(4), 6);
        schedule("Hive inspection", today.plusDays(10), 1);
    }

    private void schedule(String title, LocalDate date, int capacity) {
        UUID id = UUID.randomUUID();
        sessions.put(id, new Workshop(id, title, date, capacity));
    }

    public Workshop workshop(UUID id) {
        Workshop session = sessions.get(id);
        if (session == null) {
            throw new NoSuchElementException("No such session");
        }
        return session;
    }

    public synchronized int remaining(UUID id) {
        int taken = (int) reservations.values().stream()
            .filter(r -> r.workshop().equals(id))
            .count();
        return workshop(id).places() - taken;
    }

    public List<Workshop.Listing> upcoming(LocalDate from) {
        return sessions.values().stream()
            .filter(session -> !session.date().isBefore(from))
            .sorted(Comparator.comparing(Workshop::date))
            .map(session -> new Workshop.Listing(session, remaining(session.id())))
            .toList();
    }

    public synchronized Reservation find(UUID reference) {
        Reservation entry = reservations.get(reference);
        if (entry == null) {
            throw new NoSuchElementException("Reservation has expired");
        }
        return entry;
    }

    public synchronized void add(Reservation entry) {
        boolean duplicate = reservations.values().stream().anyMatch(r ->
            r.workshop().equals(entry.workshop()) && r.owner().equals(entry.owner()));
        if (duplicate) {
            throw new IllegalStateException("Already booked");
        }
        reservations.put(entry.reference(), entry);
    }

    public synchronized List<Reservation.Ticket> forMember(UUID id) {
        return reservations.values().stream()
            .filter(r -> r.owner().equals(id))
            .sorted(Comparator.comparing(Reservation::created))
            .map(Reservation::ticket)
            .toList();
    }

    public synchronized void cancel(UUID reference) {
        reservations.remove(reference);
    }
}
