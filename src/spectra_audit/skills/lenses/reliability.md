---
id: reliability
name: Reliability
order: 7
hue: "#35c9d6"
summary: Bugs that break production (errors, leaks, concurrency, timeouts, edge cases)
kinds: [source]
strong: '(?i)\b(?:async|await|Promise|thread\w*|goroutine|go\s+func|chan|mutex|lock|retry|timeout|pool|queue|worker|subprocess|socket|stream|setInterval|setTimeout|asyncio|concurrent|cache)\b'
weak: '(?i)\b(?:try|except|catch|finally|defer|close|open|while|recursive|parse\w*|split|index|date\w*|timezone|encode|decode|null|None|nil|undefined)\b'
paths: '(?i)(worker|job|task|queue|service|client|server|util|helper|core|lib|scheduler|consumer|producer|stream|cache|sync|pool|manager)'
---
## Mission
Find defects that will crash, hang, corrupt data or give wrong results in normal use.

## Procedure
1. Read each function asking: what inputs and what order of events does it assume? Then look for a caller, a retry or a slow dependency that breaks the assumption.
2. Errors: swallowed, logged but treated as success, caught too broadly, or turned into a default that hides an outage. What state is left when line N of M throws?
3. Resources: files, connections, locks, timers, listeners and tasks released on every path, including the error path.
4. Waiting: every network and process call needs a limit. Retries need a cap, a delay and an operation that is safe to repeat.
5. Concurrency: shared state without a lock, a lock taken in two orders, work started and never awaited, a check made before an `await` and used after it.
6. Growth: loops over all rows, caches and maps that never shrink, recursion on outside data, regular expressions with nested repeats on long input.
7. Edges: empty, one, last page, midnight, month end, daylight saving, time zones, non-ASCII text, very long input, zero as a valid value.

## Patterns
### python
- Mutable default arguments, `except Exception: pass`, `asyncio.create_task` without keeping a reference, blocking calls in `async def`, generators used twice, `datetime.now()` mixed with aware times, `is` on numbers or strings, a late-binding closure in a loop, `requests` without `timeout`.
### javascript
- Promises not awaited, `forEach(async ...)`, `Promise.all` where one failure drops the rest, `if (value)` when `0` or `""` is valid, `==`, `useEffect` with missing cleanup or dependencies, `JSON.parse` without a guard, `sort()` on numbers, stale closures, `parseInt` in `map`.
### java
- `==` on `Integer` or `String`, non-thread-safe `SimpleDateFormat` or `HashMap` shared between threads, `Optional.get()`, streams not closed, `@Transactional` on private or self-called methods, swallowed `InterruptedException`.
### go
- Goroutine that blocks forever on a channel, `defer` in a loop, unchecked `err`, shadowed `err`, writes to a nil map, map used from several goroutines, `resp.Body` not closed, `http.Client` without `Timeout`, loop variable capture before Go 1.22.
### php
- Unchecked `false` returns, `json_decode` errors ignored, state kept between requests in long-running workers.
### ruby
- `rescue => e` with no action, `nil` from `find_by` used directly, class-level state shared between threads, N+1 in loops.
### csharp
- `async void`, `.Result` or `.Wait()` deadlocks, `HttpClient` created per call, disposal missed, multiple enumeration of `IEnumerable`.
### rust
- `unwrap`/`expect` on outside data, indexing that can panic, a `std` mutex held across `.await`, `as` casts that truncate.
### c
- Unchecked return values, missing `errno` handling, signal handlers that call unsafe functions.
### shell
- No `set -euo pipefail`, unquoted variables, `cd` without a check before `rm`, exit code lost in a pipe.
### swift
- Force unwraps on outside data, retain cycles in closures, UI work off the main actor.

## Not findings
- Style, naming, missing comments, "could be refactored".
- A missing null check when the type system or a caller you read rules it out.
- Micro-optimisations. Report slowness only when growth makes it fail.

## Proof
The input or timing, the line that misbehaves, and what the user sees or which data is wrong.

## Severity
Reliability has no attacker by default, so set severity by effect, without a CVSS vector: data loss or an outage in normal use is high; wrong results or a failing feature is medium; rare or recoverable is low. When an outsider can trigger it at will, use `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (7.5).

## CWE
unhandled exception 755, ignored error 391, resource leak 772, unlimited resources 770, deadlock 833, race 362, null 476, infinite loop 835, slow regex 1333, off by one 193, missing timeout 400, wrong calculation 682
