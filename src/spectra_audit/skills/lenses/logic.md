---
id: logic
name: Business logic
order: 6
hue: "#3fd6a0"
summary: Rules the program should enforce but does not (money, limits, state, races)
kinds: [source]
strong: '(?i)\b(?:price|amount|total|balance|credit|debit|refund|charge|payment|invoice|checkout|cart|coupon|discount|quantity|stock|inventory|transfer|withdraw|subscription|quota|limit|status|state|approve\w*|webhook|idempoten\w*|stripe|paypal|razorpay)\b'
weak: '(?i)\b(?:transaction|commit|lock|for_update|select_for_update|atomic|decimal|round|currency|expires?|deadline|schedule|vote|reward|points|referral|trial)\b'
paths: '(?i)(order|payment|billing|checkout|cart|invoice|subscription|wallet|transfer|booking|coupon|inventory|service|workflow|domain|usecase|webhook|contract)'
---
## Mission
Find ways to break the rules of the product: pay less, get more, skip a step, act twice.

## Procedure
1. Write down the rules the code tries to enforce (who pays what, which state follows which, how many times). Names, comments, enums and tests tell you.
2. For each rule, find the one place that enforces it, then look for a path around it: another endpoint, a bulk action, an admin import, a webhook, an old API version.
3. Values the server should compute but accepts from the caller: price, total, currency, discount, user id, status, timestamps.
4. Numbers: negative, zero, huge, fractional, `NaN`, wrong currency, rounding in the caller's favour, floats for money.
5. State changes: can a cancelled order be shipped, a used coupon be used again, a refund be larger than the payment? Is the current state checked in the same statement that changes it?
6. Do it twice at the same moment. Read, check, then write without a lock or a condition in the `UPDATE` lets both requests pass. Look at balances, stock, coupons, votes, invites, one-time codes.
7. Payment and other webhooks: signature checked on the raw body, amount and currency compared with the order, replay and out-of-order events handled.
8. Partial failure: money taken and order not saved, or the reverse. What does a retry do?

## Patterns
### python
- `obj.balance -= x; obj.save()` loses updates; use `F()` or `select_for_update()` inside `transaction.atomic()`. `float` for money.
### javascript
- `const u = await get(); u.credits--; await u.save()`; `parseInt` that turns `"1e9"` into `1`; missing check that `typeof qty === "number" && qty > 0`; price read from `req.body`.
- Stripe: `constructEvent` needs the raw body; trusting the success page instead of the webhook.
### java
- `@Transactional` without a lock or `@Version`; `equals` on `BigDecimal` (scale matters); integer overflow in totals.
### go
- Read, check and write in separate statements; integer overflow on conversion; `float64` amounts.
### php
- Numeric strings (`"1e3"`), loose comparison of amounts, session-based checks that two tabs can pass.
### ruby
- `if user.credits > 0` then `decrement!`; `with_lock` missing; `find_or_create_by` without a unique index.
### csharp
- Missing concurrency token, `double` for money, `async void` steps in a workflow.
### solidity
- External call before the state update (reentrancy), price read from a pool that one transaction can move, division before multiplication, unchecked return of `transfer`, missing slippage or deadline, signatures without nonce or chain id.

## Not findings
- Rules you would like to exist but that nothing in the product suggests.
- Races whose only effect is cosmetic.
- Limits enforced by a database constraint you have seen (unique, check, foreign key).

## Proof
The rule, the requests in order (for races, which two overlap and between which lines), and the resulting state, with numbers.

## Severity
- Free goods, money creation or theft: `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` (6.5), use `C:H` or `A:H` where they apply; races use `AC:H`
- Unsigned payment webhook: `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N` (7.5)

## CWE
business rule 840, workflow 841, race 362, check-then-use 367, client-side trust 602, quantity 1284, replay 294, integer overflow 190, rounding 682, reentrancy 1265
