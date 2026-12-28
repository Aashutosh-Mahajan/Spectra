# Changelog

## 2.0.0

Not yet published as a release. Install it from the `main` branch.

### New

- Audits run in the coding agent you already use. No API key is entered into Spectra.
- An MCP server that plans the audit, serves the code and checks what the agent claims.
- `spectra connect` registers Spectra in your agents.
- Twelve lenses, second opinions for serious findings, and three depths.
- A static scan for eight languages, credentials, configuration and vulnerable dependencies.
- `spectra ci`, a GitHub action, and a baseline for older projects.
- Reports as PDF, HTML, Markdown, JSON and SARIF. The PDF has a cover, contents, a summary and every finding in one layout.
- A new logo, and one set of colours in the terminal and the reports.

### Changed

- `spectra -d FOLDER` is now `spectra FOLDER`. `-d` sets the depth.

### Removed

- The OpenAI key in `.spectra/.env`. The [upgrade notes](README.md#coming-from-spectra-1) say what to do with it.

## 1.x

The first version, which audited with an OpenAI key. It gets no more fixes.
