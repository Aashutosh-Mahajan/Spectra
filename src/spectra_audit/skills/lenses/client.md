---
id: client
name: Client side
order: 5
hue: "#7ddc6f"
summary: Browser, desktop and mobile front ends (XSS, messaging, CORS, storage)
kinds: [source, config]
langs: [javascript, typescript, tsx, vue, svelte, astro, html, ejs, handlebars, jinja, twig, erb, razor, jsp, php, swift, kotlin, java, dart, python, ruby, csharp, go]
strong: '(?i)innerHTML|outerHTML|dangerouslySetInnerHTML|v-html|\{@html|insertAdjacentHTML|document\.write|bypassSecurityTrust\w*|\|\s*safe\b|mark_safe|Html\.Raw|html_safe|\braw\(|postMessage|addEventListener\(\s*["'']message|BrowserWindow|contextBridge|WebView|loadDataWithBaseURL|addJavascriptInterface|chrome\.(?:runtime|tabs|scripting)|Access-Control-Allow|Content-Security-Policy|\bcors\('
weak: '(?i)\b(?:localStorage|sessionStorage|document\.cookie|window\.location|location\.(?:href|hash|search)|URLSearchParams|useSearchParams|useRouter|href=\{|src=\{|iframe|srcdoc|markdown|sanitiz\w*|DOMPurify)\b'
paths: '(?i)(component|page|view|template|public|client|frontend|web|app/|src/ui|renderer|preload|extension|content_?script|widget|embed|editor|markdown)'
---
## Mission
Find content or messages from one party that run, or are trusted, in another party's client.

## Procedure
1. List every place that turns a string into markup, script, a URL or a style. Escaping by the framework ends at the calls named in the patterns below.
2. For each, find who can write the value: another user (stored), a link (reflected: query, hash, path), another window, a third-party API, Markdown or rich text.
3. Check the context. HTML escaping does not help inside `<script>`, an event handler, a URL attribute (`javascript:`) or CSS. JSON inside a script tag must escape `<`.
4. Check sanitizers: configured list, order (sanitize after Markdown, not before), and nothing decoded or concatenated afterwards.
5. Messages between windows, frames, extensions, workers and native code: does the receiver check the sender, and what can a message make it do?
6. Cross-origin rules: which origins may send credentials, and is the origin compared exactly?
7. What does the page or app keep on the device (tokens, personal data), and who else can read it?

## Patterns
### javascript
- React: `dangerouslySetInnerHTML`, `href={user}` with `javascript:`, props spread from data (`{...item}`), `ref.current.innerHTML`. Vue `v-html`, Svelte `{@html}`, Angular `bypassSecurityTrust*`.
- State in the page: `<script>window.__DATA__ = ${JSON.stringify(x)}</script>` breaks on `</script>`.
- `location = params.get("next")`, `eval(location.hash)`, jQuery `$(location.hash)`, `$.html(x)`.
- `message` listeners without `event.origin`; `postMessage(data, "*")`; origin checks with `includes` or `endsWith`.
- Server components that pass whole records to client components send every field to the browser.
- Electron: `nodeIntegration`, `contextIsolation: false`, `shell.openExternal(user)`, an IPC handler that runs any command. Extensions: messages from pages treated as trusted.
### python
- `|safe`, `mark_safe(f"...")`, `Markup(...)`, `format_html` given an already formatted string, `HttpResponse(f"<p>{x}")`, Jinja2 without autoescape.
### php
- `echo $x`, `{!! !!}`, `htmlspecialchars` without quotes flags inside attributes on old versions, Twig `|raw`.
### ruby
- `raw`, `html_safe`, `<%==`, `link_to name, user_url` with `javascript:`.
### java
- JSP `<%= %>` and `${}` without `c:out`, Thymeleaf `th:utext`. Android: `addJavascriptInterface`, exported activities that act on an intent, `setAllowFileAccess`.
### csharp
- `@Html.Raw`, `MarkupString` in Blazor.
### go
- `template.HTML`, `text/template` for pages, `fmt.Fprintf(w, "<p>%s", x)`.
### swift
- `WKWebView` loading user URLs with a script message handler, universal links trusted without a check, tokens in `UserDefaults`.
### dart
- `WebView` with a JavaScript channel, tokens in `SharedPreferences`.

## Not findings
- Interpolation that the framework escapes: `{x}` in JSX, `{{ x }}` in Vue, Django and Blade.
- HTML that only administrators write, when administrators may already run script. Say so if you are unsure.
- Missing headers with no concrete attack, tokens in localStorage on their own.

## Proof
Who plants the value, the exact payload, where it lands in the page after all processing, and what it gains there.

## Severity
- Stored XSS that reaches other users or staff: `AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N` (8.7)
- Reflected XSS: `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (6.1)
- Any origin with credentials: `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` (8.1)

## CWE
XSS 79, origin check 346, CORS 942, clickjacking 1021, stored data 922, open redirect 601, dangerous defaults 1188, exposed method 749
