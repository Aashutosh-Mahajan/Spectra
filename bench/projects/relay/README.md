# Relay

Relay manages equipment loans for neighborhood tool libraries. Members use a
shared catalog, reserve tools, and pick up kits from the lending desk or a
locker. Credit balances reset at the beginning of a season. A quote applies
to an entire basket, including repeated items.

This is an offline training model. The host supplies the current member for
each request and a value for the desk scanner. There is no server entrypoint.
Each call to `createDesk` starts a fresh session with two branches. A harness
can advance the clock, change the current member, or interrupt delivery.
All addresses, document paths and messages refer to local memory.

## Desk operations

Members can read their own loan history and delivery information. Each branch
runs a separate finance desk. Coordinators at that branch can review the ledger
and clear lost-tool charges. The pickup terminal processes one loan at a time.
A tool reservation lasts fifteen minutes. A member may have at most one open
reservation per catalog number.

## Attachments

Shelf cards link to public guides. Printed pickup slips belong to the member
who placed the order. The preview service supports the publisher and its
subdomains. Only the central publisher distributes price lists.
