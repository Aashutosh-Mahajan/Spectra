# Configuration

[Back to the README](../README.md)

`spectra init` writes `spectra.toml` with every setting explained. Your own defaults go to `~/.spectra/config.toml` in the same form. Command line options win over both.

```toml
[audit]
depth = "standard"
jobs = 3                          # sessions at the same time
exclude = ["docs/**"]             # leave out
only = ["services/api/**"]        # audit nothing else
include = ["vendor/ours/**"]      # read although it looks like third-party code
lenses = ["access", "injection"]  # default: all that fit

[ci]
fail_on = "high"
min_confidence = "medium"

[rules]
disable = ["docker-unpinned-base"]

[rules.severity]
docker-runs-as-root = "low"
```

## A lens of your own

A lens of your own is a Markdown file in `~/.spectra/skills`. `spectra skills access` shows how a built-in one is written.

```markdown
---
id: payments
name: Payments
summary: How money is charged, refunded and booked
strong: '(?i)\b(?:charge|refund|ledger|payout)\w*'
---
## Mission
Find every way money moves without a matching ledger entry.

## Procedure
1. List each place that charges, refunds or pays out.
2. For each one, find the ledger entry and check that both happen or neither does.
```

`strong` picks the files: those that match it are read with this lens.
