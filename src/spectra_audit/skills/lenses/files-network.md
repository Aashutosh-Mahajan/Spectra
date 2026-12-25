---
id: files-network
name: Files & network
order: 4
hue: "#d7dd4a"
summary: Paths, uploads, archives, outgoing requests, redirects and XML
kinds: [source, config]
strong: '(?i)\b(?:open|sendFile|send_file|send_from_directory|createReadStream|readFile\w*|writeFile\w*|FileInputStream|os\.Open|os\.Create|file_get_contents|file_put_contents|move_uploaded_file|extractall|unzip\w*|ZipFile|tarfile|multer|upload\w*|multipart|urlopen|requests\.\w+|axios\w*|fetch|http\.Get|HttpClient|RestTemplate|WebClient|curl_\w+|redirect\w*|XMLParser|DocumentBuilder\w*|lxml|etree)\s*[.(]'
weak: '(?i)\b(?:filename|filepath|path\.join|os\.path|download|attachment|webhook|callback_?url|proxy|image_?url|avatar|import_?url|next_?url|return_?to|s3|bucket|tempfile|symlink)\b'
paths: '(?i)(file|upload|download|storage|media|image|avatar|attachment|archive|zip|import|export|proxy|fetch|webhook|crawl|scrap|preview|redirect|http|client|xml|backup)'
---
## Mission
Find requests that make the server read, write or contact something the caller chose and should not reach.

## Procedure
1. List every file operation and every outgoing request whose target is not a constant.
2. For paths: resolve the final path the way the program does. Is it checked after joining and resolving links, against the base folder with a trailing separator? A check for `..` alone misses absolute paths, encoded separators, `..\\` on Windows and links.
3. For uploads: who picks the stored name, the extension and the content type? Can the file be served from the same origin as HTML or SVG? Is size limited before it is read into memory?
4. For archives: check every member's path, links, count and unpacked size.
5. For outgoing requests: who picks scheme, host and port? A block-list of `localhost` misses `127.1`, `[::]`, `0.0.0.0`, decimal addresses, a DNS name that points inside, and a redirect from an allowed host. Look for access to `169.254.169.254` and to internal services that trust the network.
6. For redirects: is the target compared with an exact list? `startsWith("https://good.com")` accepts `https://good.com.evil.io`; `//evil.io` and `/\evil.io` leave the site.
7. For XML, SVG, DOCX and XLSX parsers: are external entities and DTDs off?

## Patterns
### python
- `os.path.join(base, x)` drops `base` when `x` is absolute. `send_file(x)`; `Path(base) / x`; `tarfile.extractall` without `filter="data"`; `lxml` with `resolve_entities`; `requests.get(x)` following redirects; `urlopen` accepting `file://`.
### javascript
- `path.join(dir, req.params.name)` without a check after `path.resolve`; `res.sendFile` without `root`; `fs` calls with decoded names; `multer` using `originalname`; `fetch(req.query.url)`; image and PDF renderers that load remote content.
### java
- `new File(dir, name)` without `getCanonicalPath`; `ZipEntry.getName()` written directly; `MultipartFile.getOriginalFilename()`; `URL.openStream()`; XML factories with default settings.
### go
- `filepath.Join` cleans but does not confine; use `os.Root` or `filepath.IsLocal`. `http.ServeFile(w, r, x)`; `http.Get(x)`.
### php
- `file_get_contents($x)` also reads `http://` and `php://`; `include`; `$_FILES[..]["name"]` and `["type"]` are the caller's words; `simplexml_load_string` with `LIBXML_NOENT`.
### ruby
- `send_file params[:f]`, `File.join(dir, params[:f])`, `URI.open(x)`, `Zip::File` extraction without checks.
### csharp
- `Path.Combine(root, x)` drops `root` when `x` is rooted; `IFormFile.FileName`; `XmlDocument` with a resolver; `HttpClient.GetAsync(x)`.

## Not findings
- Paths built from server-generated ids or from an allow-list lookup.
- Outgoing requests to a fixed host where only an encoded path segment or query value varies.
- Files read by a command-line tool that its own user points at, unless it runs with more rights than that user.

## Proof
The input, the final path or URL after the program's own processing, and what comes back or gets written.

## Severity
- Read any file, or reach cloud credentials, without login: `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (7.5)
- Write a file that the server later runs: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (8.8)
- Open redirect alone: `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` (6.1); low when it leads nowhere useful

## CWE
path traversal 22, link following 59, upload 434, decompression bomb 409, SSRF 918, open redirect 601, XXE 611, permissions 732, temp file 377
