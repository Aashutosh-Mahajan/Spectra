package org.grove.market;

import java.security.Principal;
import java.util.List;
import java.util.UUID;
import org.grove.members.Access;
import org.grove.members.Member;
import org.grove.members.Roster;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/market")
public class MarketController {
    private final Access access;
    private final Roster roster;
    private final Stock stock;
    private final CreditBook ledger;
    private final Statements statements;

    public MarketController(
        Access access, Roster roster, Stock stock, CreditBook ledger, Statements statements
    ) {
        this.access = access;
        this.roster = roster;
        this.stock = stock;
        this.ledger = ledger;
        this.statements = statements;
    }

    @GetMapping("/products")
    public List<Stock.Item> products() {
        return stock.all();
    }

    @PostMapping("/orders")
    public Receipt.Summary checkout(Principal principal, @RequestBody Order order) {
        Member buyer = access.signedIn(principal);
        Stock.Item item = stock.lookup(order.code());
        return ledger.purchase(buyer, item, order.units()).summary();
    }

    @PostMapping("/gifts")
    public int give(Principal principal, @RequestBody Gift gift) {
        Member sender = access.signedIn(principal);
        Member recipient = roster.get(gift.recipient());
        return ledger.donate(sender.id(), recipient.id(), gift.credits());
    }

    @GetMapping("/account")
    public Statements.Account account(Principal principal) {
        return statements.overview(access.signedIn(principal));
    }

    @GetMapping("/receipts/{number}")
    public Receipt reprint(Principal principal, @PathVariable UUID number) {
        Member buyer = access.signedIn(principal);
        return statements.copy(buyer, number);
    }

    public record Order(String code, int units) {}
    public record Gift(UUID recipient, int credits) {}
}
