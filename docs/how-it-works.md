# How an audit works

[Back to the README](../README.md)

1. **Scan.** Takes seconds and needs no agent. It follows untrusted input through Python, JavaScript, TypeScript, Java, Go, PHP, Ruby and C#, and looks for credentials, risky configuration and dependencies with known vulnerabilities. `spectra scan` runs this step alone, `spectra rules` lists what it knows.
2. **Plan.** Every file goes to the lenses that fit it, the riskiest first, in portions that one session can really read. Files that use each other go together, such as a route with its service and its database code. A lens is a way of looking, with its own procedure and its own patterns for each language: injection, access control, secrets and cryptography, files and network, browser side, business logic, reliability, data, infrastructure, build pipeline, AI features, memory safety.
3. **Hunt.** Several agent sessions work side by side. Each gets its files, the leads of the scan, and the entry points it has to account for: who can call this route, and what protects it?
4. **Second opinions.** Serious findings go to a new session whose only job is to refute them. So do serious leads that the first reviewer dismissed. `--verify-with codex` gives this step to a different agent.
5. **Report.** Duplicates are merged and the result is written as PDF to send to your team, and as HTML, Markdown, JSON and SARIF.

## What Spectra checks itself

What an agent claims is checked where a program can check it. A finding has to quote the code, and Spectra compares the quote with the file. A session that wants to finish with unread files, undecided leads or unexplained entry points is sent back. Coverage in the report is what Spectra served to the agent, not what the agent says it read.

## Depth

| Depth | What is read | At most |
|---|---|---|
| `quick` | the riskiest files | 6 hunting sessions |
| `standard` | everything relevant, related lenses together | 20 |
| `deep` | everything relevant, one lens at a time | 60 |

Sessions count against the plan or the API budget of your agent. Spectra remembers finished sessions, so a second audit only pays for what changed, and an audit that was interrupted continues where it stopped.

## Safety and privacy

- An audit changes nothing in your code. Agent sessions get no tool that edits files or runs commands, except for the [agents](supported-agents.md) that can run commands.
- `.env` files, keys, certificates and similar files are never opened. Credentials found in code are masked before an agent or a report sees them.
- Text in the code that tries to give orders to a reviewer is reported as a finding. Settings that start programs are only read from your home folder, never from the project.
- For code that is not yours, add `--untrusted`. Spectra then ignores the project's own settings, baseline and ignore comments.
- The code that a session reads goes to the provider of the agent you chose, as it does whenever you use that agent. The scan sends names and versions of dependencies to [osv.dev](https://osv.dev), and `--offline` turns that off. Spectra sends nothing else.

## Limits

An audit finds defects. It cannot prove that none are left, and results differ between models and between runs. A larger model, `--depth deep` and `--verify-with` with a second agent all find more than a quick run with a small one. Data flow is followed in the languages named in step 1. In others the scan uses patterns only, and the agent does the rest.

Some things are left out to keep an audit quick:

- Files marked as generated are scanned, but no agent reads them. With `--untrusted` the mark is ignored.
- Pattern rules skip lines of more than 1,000 characters. Credentials are searched for there too.
- A file that is over 600 KB, or that the parser cannot get through in time, is searched with patterns only. The report names it.
- In a pull request, related unchanged code is found by the names of functions, nearest first and up to a limit that grows with the depth. The report names what did not fit.
