---
id: injection
name: Injection
order: 1
hue: "#ff5c6c"
summary: Outside input that an interpreter runs as code (SQL, shell, templates, eval, deserializers)
kinds: [source, config]
strong: '\.(?:execute|executemany|raw|query|queryRaw\w*|executeRaw\w*|extra|literal|createQuery|createNativeQuery|FromSqlRaw|ExecuteSqlRaw|find_by_sql|whereRaw|orderByRaw|selectRaw|aggregate)\(|\b(?:subprocess|child_process|os\.system|os\.popen|exec\.Command|ProcessBuilder|Runtime\.getRuntime|Process\.Start|shell_exec|proc_open|popen|backtick)\b|\b(?:eval|exec|pickle|marshal|unserialize|ObjectInputStream|readObject|yaml\.load|Marshal\.load|render_template_string|parseExpression|new Function|vm\.run\w*)\b'
weak: '(?i)\bselect\s.+\sfrom\s|\binsert\s+into\b|\bupdate\s+\w+\s+set\b|\border\s+by\b|\$where\b|\btemplate\b|\bldap\b|\bxpath\b'
paths: '(?i)(quer(y|ies)|repositor|dao|database|/db|search|report|export|import|filter|admin|worker|job|task|exec|command|template)'
---
## Mission
Find values an outsider controls that reach an interpreter as part of the code instead of as data.

## Procedure
1. List every interpreter call in your files: queries, shell commands, template rendering, eval, deserializers. For each, name the parts that vary at run time.
2. Walk each varying part back to where it is born. Use `spectra_trace` on the enclosing function to find its callers; keep going until you reach an entry point or a constant.
   - Untrusted: request data, headers, cookies, file names and contents, queue messages, webhooks, database columns that users write, model output, environment of a shared machine.
   - Not untrusted: constants, server-generated ids, values parsed to a number, results of an allow-list lookup.
3. Check the position. Binding protects values only. Table and column names, `ORDER BY`, `ASC/DESC`, `LIMIT`, operators, JSON paths and `IN (...)` lists built with join stay open.
4. Check second order: a value stored safely by one handler and pasted raw into a query, command or template by another (reports, exports, cron jobs, admin pages).
5. Check argument injection: a list-form command is still open when a value may start with `-` (git, tar, curl, ffmpeg, find, ssh). It needs `--` or a check.
6. When a helper takes a raw string (`run_query(sql)`), look at every caller, not only the ones in your files.

## Patterns
### python
- `text(f"...")`, `.extra(where=...)`, `RawSQL`, `.raw()`, `cursor.execute("..." % x)`.
- `Model.objects.filter(**request.GET.dict())` lets the caller add lookups such as `password__startswith`; `order_by(user_value)` can sort by a related secret field.
- `user_string.format(obj)` reaches attributes (`{0.__class__...}`).
- Loaders that execute: `pickle`, `dill`, `joblib.load`, `shelve`, `torch.load` without `weights_only=True`, `numpy.load(allow_pickle=True)`, `yaml.load` without a safe loader, `pandas.read_pickle`. Also when the bytes come from Redis or a queue others can write.
- `getattr(obj, name)()` and `import_module(name)` with a caller's name.
### javascript
- `$queryRawUnsafe`, `sequelize.literal`, `knex.raw`, `.query(\`...${x}\`)`.
- Objects where a string is expected: `findOne({ token: req.query.token })` accepts `?token[$ne]=x` and JSON bodies `{"$gt": ""}`. With `mysql`/`mysql2`, `password = ?` bound to an object becomes `password = \`password\` = 1`, which is true.
- `exec()` with a built string; `execFile`/`spawn` with a value that may start with `-`; `spawn(..., { shell: true })`.
- `vm` is not a sandbox. `new Function`, `_.template(user)`, `ejs.render(user)`, `Handlebars.compile(user)`.
- Deep merge of a request body (`_.merge`, own recursive merge) sets `__proto__`.
### java
- JPQL, HQL or native queries built with `+`; MyBatis `${}`; `JpaSort.unsafe`; `JdbcTemplate` with a concatenated string.
- SpEL, OGNL, MVEL and Velocity/FreeMarker templates from input; JNDI lookups.
- `ObjectInputStream`, Jackson default typing or `@JsonTypeInfo(use = Id.CLASS)`, XStream, SnakeYAML before 2.0.
### go
- `fmt.Sprintf` into `db.Query`; GORM `Where(str)`, `Order(str)` and inline conditions: `db.First(&u, idString)` treats a string as SQL.
- `exec.Command("sh", "-c", x)`; `template.HTML(x)`.
### php
- `DB::raw`, `whereRaw`, `orderByRaw`; string-built PDO or mysqli queries; `prepare()` around an already concatenated string.
- `unserialize` (use `allowed_classes => false`), `phar://` paths in file functions, `include $x`, fifth argument of `mail()`, `Blade::render($x)`.
### ruby
- `where("a = '#{x}'")`, `order(params[:sort])`, `pluck`, `find_by_sql`, `exists?(params[:id])`.
- `send(params[:m])`, `constantize`, `Marshal.load`, `YAML.unsafe_load`, `render inline:`, `open("|cmd")`.
- `^` and `$` match per line; validation needs `\A` and `\z`.
### csharp
- `FromSqlRaw($"...")`, `ExecuteSqlRaw`, `SqlCommand("..." + x)`, Dapper with interpolated strings, string-based dynamic LINQ.
- `BinaryFormatter`, Json.NET `TypeNameHandling`, `Process.Start("cmd", "/c " + x)`.
### rust
- `sqlx::query(&format!(..))`, `diesel::sql_query(format!(..))`, `Command::new("sh").arg("-c")`.
### shell
- Unquoted `$var`, `eval`, `bash -c "$x"`, `find ... -exec sh -c "... {}"`, file names that start with `-`.

## Not findings
- Values bound as parameters, or compared by an ORM with a type the framework enforces.
- Input that only a developer or operator supplies on their own machine, unless it crosses a privilege boundary.
- "Dangerous if someone later passes input" with no such caller today.

## Proof
The path from entry point to interpreter, the exact input, and the text the interpreter receives after substitution.

## Severity
- Reachable without login, reads or writes the database or runs commands: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8)
- Any signed-in user: `PR:L` (8.8). Administrators only: `PR:H` (7.2). Local input only: `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (7.8)

## CWE
SQL 89, NoSQL 943, command 78, argument 88, code 94, template 1336, deserialization 502, LDAP 90, XPath 643, CRLF 93, prototype pollution 1321
