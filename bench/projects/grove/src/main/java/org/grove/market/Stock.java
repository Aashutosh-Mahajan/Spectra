package org.grove.market;

import java.util.List;
import java.util.NoSuchElementException;
import org.springframework.stereotype.Component;

@Component
public class Stock {
    private final List<Item> products = List.of(
        new Item("T04", "Bamboo stakes", 3),
        new Item("P08", "Compostable pots", 5),
        new Item("G31", "Borage seeds", 2),
        new Item("R15", "Rooting mix", 7)
    );

    public List<Item> all() {
        return products;
    }

    public Item lookup(String code) {
        return products.stream()
            .filter(item -> item.code().equals(code))
            .findFirst()
            .orElseThrow(() -> new NoSuchElementException("Unknown item"));
    }

    public record Item(String code, String name, int price) {
        public Item {
            if (price <= 0) {
                throw new IllegalArgumentException("Pricing unavailable");
            }
        }
    }
}
