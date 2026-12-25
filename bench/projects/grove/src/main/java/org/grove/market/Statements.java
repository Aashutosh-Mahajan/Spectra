package org.grove.market;

import java.util.List;
import java.util.UUID;
import org.grove.members.Access;
import org.grove.members.Member;
import org.springframework.stereotype.Service;

@Service
public class Statements {
    private final CreditBook ledger;
    private final Access access;

    public Statements(CreditBook ledger, Access access) {
        this.ledger = ledger;
        this.access = access;
    }

    public Account overview(Member member) {
        return new Account(
            member.displayName(),
            ledger.available(member.id()),
            ledger.history(member.id())
        );
    }

    public Receipt copy(Member member, UUID number) {
        Receipt receipt = ledger.get(number);
        access.requireOwner(member, receipt.buyer());
        return receipt;
    }

    public record Account(String member, int credits, List<Receipt.Summary> orders) {}
}
