---
id: data
name: Data & privacy
order: 8
hue: "#4aa8ff"
summary: Stored data (integrity, transactions, migrations, personal data)
kinds: [source, config]
langs: [python, javascript, typescript, tsx, java, kotlin, scala, go, php, ruby, csharp, rust, sql, prisma, elixir, swift, dart, graphql]
strong: '(?i)\b(?:migration\w*|create\s+table|alter\s+table|drop\s+(?:table|column)|foreign\s+key|unique|index|transaction|commit|rollback|savepoint|bulk_create|insertMany|upsert|on\s+conflict|models\.\w+Field|@Entity|@Column|mongoose\.Schema|schema\.\w+|email|phone|address|ssn|date_of_birth|passport)\b'
weak: '(?i)\b(?:select|insert|update|delete|query|save|find\w*|where|join|cache\w*|redis|serialize\w*|export|backup|delete_?account|gdpr|consent|analytics|track\w*)\b'
paths: '(?i)(migration|schema|model|entit|repositor|dao|database|/db|store|seed|serializer|dto|export|analytics|backup|prisma)'
---
## Mission
Find ways stored data becomes wrong, lost, or visible to people who should not see it.

## Procedure
1. Compare code with schema. Rules the code relies on (one per user, never null, must exist) need a constraint, because two requests or a script will break them.
2. Transactions: which writes belong together? Is everything that can fail inside, and are emails, queue messages and HTTP calls outside?
3. Lost updates: read, change in memory, write back whole rows. Upserts that overwrite newer data.
4. Migrations: locks on big tables, new `NOT NULL` without default, dropped or renamed columns while the old version still runs, data changes that cannot be undone, index creation that blocks writes.
5. Deletes: cascade that removes too much or leaves orphans; soft-deleted rows that still appear in lists, counts, exports or unique checks.
6. Personal data: does the reply, log, export, cache or analytics event carry more than the screen needs? Whole records returned where three fields are used?
7. Caches: key without user or tenant, private replies stored by a shared cache, stale permissions.
8. Growth: queries in a loop, lists without a limit, filters on unindexed columns of large tables.

## Patterns
### python
- `get_or_create` without a unique constraint, `bulk_update` that skips signals, `transaction.atomic()` that catches the error inside, `on_commit` missing before sending a task, serializers that expose every field.
### javascript
- Prisma `$transaction` around code that calls external APIs, Mongoose `save()` on a stale document, `find()` without `limit`, `res.json(user)` with the password hash, Redis keys without the user id.
### java
- `CascadeType.ALL` with `orphanRemoval`, entities returned as JSON, lazy loading in a loop, `ddl-auto=update` in production.
### go
- `rows.Err()` ignored, `defer tx.Rollback()` missing, structs with a hash field and no `json:"-"`.
### php
- Eloquent `$hidden` missing on password fields, queries in Blade loops, `updateOrCreate` without a unique index.
### ruby
- `validates :x, uniqueness: true` without a unique index, `update_all` that skips callbacks, `default_scope` surprises, `render json: @user`.
### csharp
- `SaveChanges` in a loop, tracking queries for read-only lists, entities returned from controllers, no concurrency token.
### sql
- `ALTER TABLE ... ADD COLUMN ... NOT NULL` on big tables, `CREATE INDEX` without `CONCURRENTLY` in PostgreSQL, missing foreign keys, `timestamp` without time zone, `float` for money.

## Not findings
- Missing index or N+1 on a table that stays small.
- Data shown to its own owner or to staff who need it.
- Personal data handled as the product clearly intends, with no extra exposure.

## Proof
The two operations and their order, or the request and the extra fields it returns, and the resulting rows or disclosure.

## Severity
- Personal data of others exposed: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (6.5), without login `PR:N` (7.5)
- No attacker: by effect. Permanent loss or corruption is high, repairable inconsistency is medium.

## CWE
exposed personal data 359, over-exposed reply 200, race 362, missing transaction 662, integrity 1284, cached private data 524, unlimited rows 770, incomplete cleanup 459
