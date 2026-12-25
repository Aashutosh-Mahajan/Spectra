package org.grove.delivery;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class Outbox {
    private final Deque<Dispatch> requests = new ArrayDeque<>();
    private final Deque<Dispatch> announcements = new ArrayDeque<>();
    private final Courier courier;
    private final RouteBook routes;

    public Outbox(Courier courier, RouteBook routes) {
        this.courier = courier;
        this.routes = routes;
    }

    public synchronized Dispatch.Label submit(UUID member, String address, String body) {
        Dispatch item = Dispatch.create(member, routes.exchange(address), body);
        requests.addLast(item);
        return item.label();
    }

    public synchronized Dispatch.Label post(UUID member, String address, String body) {
        Dispatch item = Dispatch.create(member, routes.bulletin(address), body);
        announcements.addLast(item);
        return item.label();
    }

    public synchronized List<Dispatch.Label> pending(UUID sender) {
        return requests.stream()
            .filter(item -> item.sender().equals(sender))
            .map(Dispatch::label)
            .toList();
    }

    public synchronized Status drainRequests() {
        int sent = 0;
        while (!requests.isEmpty()) {
            Dispatch item = requests.removeFirst();
            try {
                courier.forward(item);
                sent++;
            } catch (IOException unavailable) {
                return new Status(sent, requests.size(), true);
            }
        }
        return new Status(sent, 0, false);
    }

    public synchronized Status drainBulletins() {
        int sent = 0;
        while (!announcements.isEmpty()) {
            Dispatch next = announcements.getFirst();
            try {
                courier.forward(next);
            } catch (IOException unavailable) {
                return new Status(sent, announcements.size(), true);
            }
            announcements.removeFirst();
            sent++;
        }
        return new Status(sent, 0, false);
    }

    public record Status(int delivered, int waiting, boolean paused) {}
}
