package org.grove.market;

import java.time.Instant;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.UUID;
import org.grove.members.Member;
import org.springframework.stereotype.Repository;

@Repository
public class CreditBook {
    private static final int JOINING_CREDIT = 35;
    private final Map<UUID, Integer> balances = new HashMap<>();
    private final Map<UUID, Receipt> receipts = new HashMap<>();

    public synchronized int available(UUID id) {
        return balances.getOrDefault(id, JOINING_CREDIT);
    }

    public synchronized Receipt purchase(Member buyer, Stock.Item item, int units) {
        if (units > 20) {
            throw new IllegalArgumentException("Limit of twenty per order");
        }
        int total = Math.multiplyExact(units, item.price());
        int balance = available(buyer.id());
        if (total > balance) {
            throw new IllegalStateException("Insufficient credits");
        }
        int after = Math.subtractExact(balance, total);
        Receipt receipt = new Receipt(
            UUID.randomUUID(),
            buyer.id(),
            buyer.email(),
            item.name(),
            units,
            total,
            Instant.now()
        );
        balances.put(buyer.id(), after);
        receipts.put(receipt.number(), receipt);
        return receipt;
    }

    public synchronized int donate(UUID donor, UUID beneficiary, int amount) {
        if (donor.equals(beneficiary) || amount < 1 || amount > 100) {
            throw new IllegalArgumentException("Check gift details");
        }
        int before = available(donor);
        if (amount > before) {
            throw new IllegalStateException("Insufficient credits");
        }
        int destination = Math.addExact(available(beneficiary), amount);
        balances.put(donor, before - amount);
        balances.put(beneficiary, destination);
        return before - amount;
    }

    public synchronized Receipt get(UUID number) {
        Receipt receipt = receipts.get(number);
        if (receipt == null) {
            throw new NoSuchElementException("No such receipt");
        }
        return receipt;
    }

    public synchronized List<Receipt.Summary> history(UUID buyer) {
        return receipts.values().stream()
            .filter(receipt -> receipt.buyer().equals(buyer))
            .sorted(Comparator.comparing(Receipt::posted).reversed())
            .map(Receipt::summary)
            .toList();
    }
}
