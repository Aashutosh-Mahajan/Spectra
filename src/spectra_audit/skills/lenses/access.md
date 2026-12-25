---
id: access
name: Access control
order: 2
hue: "#ff8a4c"
summary: Who may do what (login, sessions, permissions, ownership, tenant isolation)
kinds: [source, config]
strong: '(?i)\b(?:login|logout|signin|signup|authenticate|authoriz\w*|permission\w*|is_?admin|is_?staff|current_?user|req\.user|role|tenant\w*|jwt|session|csrf|oauth\w*|password|reset_?token|api_?key)\b'
weak: '@(?:app|router|api|bp|blueprint)\.(?:route|get|post|put|patch|delete)|\b(?:app|router)\.(?:get|post|put|patch|delete|use|all)\(|@(?:Get|Post|Put|Patch|Delete|Request)Mapping|@Controller|\[Http(?:Get|Post|Put|Delete)|\bResolver\b|["'']use server["'']|http\.HandleFunc|params\[:id\]|findById|get_object'
paths: '(?i)(auth|login|session|user|account|admin|permission|polic|guard|middleware|route|controller|handler|view|api|resolver|tenant|org|invite|oauth|sso|token|webhook)'
---
## Mission
Find requests that succeed for someone they should not succeed for.

## Procedure
1. List every entry point in your files; your assignment names those Spectra recognised. Routes, GraphQL resolvers, RPC procedures, server actions, websocket handlers, webhooks, file downloads, internal and cron endpoints.
2. For each one answer four questions, reading the middleware or base class that you rely on:
   - Who can call it? Which guard runs, and does it run before the handler?
   - Which ids come from the caller, and where is ownership or tenant checked? The check belongs in the query or directly after the load, before any effect.
   - Which fields can the caller write? Look for role, owner, tenant, price, status, verified.
   - What does the reply contain that this caller should not see?
3. Compare siblings. When `GET /orders/:id` checks the owner, look at `PATCH`, `DELETE`, `/orders/:id/invoice`, the bulk variant and the export.
4. Sessions and tokens: random enough, expiring, replaced at login, revoked at logout and password change, stored hashed.
5. Reset, invite, email change and second factor: token tied to one user and one purpose, single use, short-lived; new email confirmed before it takes over the account; attempts limited.
6. OAuth, OIDC and SAML: `state` or PKCE checked, exact redirect URI, `iss` and `aud` checked, accounts linked only on a verified email.

## Patterns
### python
- Flask: `@login_required` written above `@app.route` does nothing, because the route registers the bare function.
- Django REST: `queryset = X.objects.all()` with no `get_queryset` filter, `permission_classes` missing or `AllowAny`, `fields = "__all__"` with writable role or owner, custom `@action` without its own permission.
- FastAPI: router without `dependencies=[Depends(...)]`; a dependency that returns `None` instead of raising.
### javascript
- `if (isAdmin(user))` where `isAdmin` is async is always true. Look for missing `await` on every check.
- Next.js: each function in a `"use server"` file is a public endpoint and must check the session itself. Middleware is not enough: check its `matcher`, and versions before 14.2.25 or 15.2.3 can be bypassed (CVE-2025-29927).
- Express: routes registered before `app.use(auth)`, or a router mounted twice. NestJS controllers without a guard. tRPC `publicProcedure` on a mutation.
- Supabase or Firebase: service-role client used in a handler that does not check the user.
### java
- `@PreAuthorize` has no effect without `@EnableMethodSecurity`, and is skipped when a method calls another in the same class.
- Matcher order in the security chain, `permitAll()` on a broad path, `findById(id)` without owner, entities bound straight from `@RequestBody`.
### go
- Middleware added to the wrong group, or after the routes. JWT key function that does not check the signing method. A missing user in the context that turns into id `0`.
### php
- `==` on tokens or hashes (`"0e1" == "0e2"` is true), `in_array` without strict mode, `Auth::loginUsingId($request->id)`, route model binding without a policy, `$request->all()` into a model.
### ruby
- `Order.find(params[:id])` instead of `current_user.orders.find`, `before_action ... only:` lists that miss a new action, `skip_before_action`, `permit!`.
### csharp
- Controller or minimal API without `[Authorize]` / `.RequireAuthorization()`, `[AllowAnonymous]` that overrides the class, entities bound from the body.
### solidity
- State-changing functions without an owner or role check, `initialize()` that anyone can call, `tx.origin` checks.
### sql
- Row-level security missing, `using (true)`, or a `security definer` function that skips it.

## Not findings
- Endpoints that are public on purpose: login, health, published content.
- A missing check in a handler when a layer you have read enforces it (global middleware, base class, database policy). Name that layer in your notes.
- CSRF when the credential is a header the browser does not attach by itself.

## Proof
The request (method, path, body), the caller's role, the line that loads or changes the object, and where you looked for the check.

## Severity
- Admin function or full account takeover without login: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8)
- Any user can read and change others' records: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` (8.1); read only: `C:H/I:N/A:N` (6.5), change only: `C:N/I:H/A:N` (6.5)
- Any user can run a function meant for another role (refund, publish, approve, export): `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` (6.5), or `C:H` when it shows what only that role may see
- `H` when changing an id or calling the route reaches everybody's records of that kind. `L` only when what is exposed or changed is minor in itself, such as a display name. Spectra counts the 6.5 cases above as high, because an account that anybody can have protects nothing
- User makes themselves administrator: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (8.8)

## CWE
missing authorization 862, wrong authorization 863, ids 639, missing authentication 306, weak authentication 287, mass assignment 915, session fixation 384, session expiry 613, CSRF 352, reset 640, token check 347, no attempt limit 307, over-exposed reply 200
