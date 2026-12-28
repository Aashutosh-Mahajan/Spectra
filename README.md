# Spectra

Spectra audits a codebase for security and reliability defects, with the coding agent you already use: Claude Code, Codex, Antigravity and [others](#agents). There is no API key to enter. Spectra is an MCP server and a command line program around it: it plans the audit, serves the code, checks every claim against the files and writes the report. Your agent does the reading.

![An audit in the terminal](https://raw.githubusercontent.com/Aashutosh-Mahajan/Spectra/main/docs/audit.png)

## Start

You need Python 3.11 or newer, and a coding agent that is installed and signed in.

```sh
pipx install git+https://github.com/Aashutosh-Mahajan/Spectra
cd your-project
spectra
```

(`uv tool install git+https://github.com/Aashutosh-Mahajan/Spectra` works too.)

Spectra asks which agent should do the audit, offers to register itself inside that agent, and asks for the model. Then it scans the project, asks how deep to go, showing how many sessions that takes, and starts. Next time your choices are already selected.

There are three ways to use it:

| Where | How |
|---|---|
| In a terminal | `spectra` asks, `spectra audit --agent claude --model sonnet --yes` does not |
| Inside your agent | `spectra connect` once, then say "Audit this project with Spectra" |
| In a build | `spectra ci`, or the [GitHub action](#in-ci) |

`spectra doctor` checks that everything is in place. `spectra --help` lists all commands.

## What an audit does

1. **Scan.** Takes seconds and needs no agent. It follows untrusted input through Python, JavaScript, TypeScript, Java, Go, PHP, Ruby and C#, and looks for credentials, risky configuration and dependencies with known vulnerabilities. `spectra scan` runs this step alone, `spectra rules` lists what it knows.
2. **Plan.** Every file goes to the lenses that fit it, the riskiest first, in portions that one session can really read. Files that use each other go together, such as a route with its service and its database code. A lens is a way of looking, with its own procedure and its own patterns for each language: injection, access control, secrets and cryptography, files and network, browser side, business logic, reliability, data, infrastructure, build pipeline, AI features, memory safety.
3. **Hunt.** Several agent sessions work side by side. Each gets its files, the leads of the scan, and the entry points it has to account for: who can call this route, and what protects it?
4. **Second opinions.** Serious findings go to a new session whose only job is to refute them. So do serious leads that the first reviewer dismissed. `--verify-with codex` gives this step to a different agent.
5. **Report.** Duplicates are merged and the result is written as PDF to send to your team, and as HTML, Markdown, JSON and SARIF.

What an agent claims is checked where a program can check it. A finding has to quote the code, and Spectra compares the quote with the file. A session that wants to finish with unread files, undecided leads or unexplained entry points is sent back. Coverage in the report is what Spectra served to the agent, not what the agent says it read.

| Depth | What is read | At most |
|---|---|---|
| `quick` | the riskiest files | 6 hunting sessions |
| `standard` | everything relevant, related lenses together | 20 |
| `deep` | everything relevant, one lens at a time | 60 |

Sessions count against the plan or the API budget of your agent. Spectra remembers finished sessions, so a second audit only pays for what changed, and an audit that was interrupted continues where it stopped.

## Agents

Spectra can start these agents itself. During an audit each session runs in an empty folder outside your project and reaches the code only through Spectra.

| Agent | Id | In a session it | Sign-in on a build server |
|---|---|---|---|
| Claude Code | `claude` | has only Spectra's tools | `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY` |
| Codex | `codex` | is refused all other tools | `CODEX_API_KEY` |
| Antigravity | `antigravity` | is refused all other tools | `GEMINI_API_KEY` |
| GitHub Copilot CLI | `copilot` | is refused all other tools | `COPILOT_GITHUB_TOKEN` |
| OpenCode | `opencode` | is refused all other tools | the key of your model provider |
| Kiro CLI | `kiro` | is refused all other tools | `KIRO_API_KEY` |
| Grok Build | `grok` | is refused all other tools | `XAI_API_KEY` |
| Factory Droid | `droid` | has only Spectra's tools | `FACTORY_API_KEY` |
| Qwen Code | `qwen` | is refused all other tools | `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL` |
| Gemini CLI | `gemini` | is refused all other tools | `GEMINI_API_KEY` |
| Amp | `amp` | can run commands | `AMP_API_KEY` |
| Kimi CLI | `kimi` | can run commands | `KIMI_API_KEY` |

Cursor, Devin Desktop (Windsurf), Zed, JetBrains Junie, Cline and Claude Desktop cannot be started from outside. `spectra connect` registers Spectra in them, and you ask for the audit there.

Good to know:

- **Tested for real:** Claude Code 2.1, Codex 0.162 and Antigravity 1.6, on Windows. The others follow the documentation of their makers and have not been tried with the real program. If one does not work, please [open an issue](https://github.com/Aashutosh-Mahajan/Spectra/issues) with the output of `spectra doctor`.
- **Gemini CLI** no longer accepts personal Google accounts. Use Antigravity, or an API key.
- **Amp and Kimi CLI** cannot be kept from running commands, and code can contain instructions for them. Spectra asks before it uses them, or needs `--allow-open-agent`.

Any other agent that runs from a command and speaks MCP can be added in `~/.spectra/config.toml`:

```toml
[agents.mine]
name = "My agent"
command = ["my-agent", "--mcp-config", "{config}", "--model", "{model}", "{prompt}"]
models = ["large", "small"]
secrets = ["MY_AGENT_KEY"]    # environment variables it may see
```

`{config}` is the path of a JSON file with an `mcpServers` table. Such an agent counts as one that can run commands, unless you add `isolation = "sealed"` (it has only Spectra's tools) or `"fenced"` (it refuses all others).

## In CI

`spectra init --ci github` writes a complete workflow. A pull request is judged by what it changes and what that can break, the main branch as a whole. The important part:

```yaml
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: Aashutosh-Mahajan/Spectra@v2
        with:
          fail-on: high
```

That is the static scan: no key, no cost, about a minute. Findings show up as annotations in the pull request and under Security > Code scanning. With an agent the change is also read, together with the unchanged code that uses it or that it uses. That finds the defects in logic and permissions that no scanner sees, such as a helper that lost its check and now opens every route that calls it:

```yaml
      - uses: Aashutosh-Mahajan/Spectra@v2
        with:
          fail-on: medium
          agent: claude
          model: sonnet
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

GitHub gives no secrets to pull requests from forks. If you accept those, keep the step without an agent for them and give the one with an agent this condition: `if: github.event.pull_request.head.repo.fork != true`. [action.yml](action.yml) describes all inputs and outputs.

`spectra init --ci gitlab` and `spectra init --ci pre-commit` print what to add there. The commit hook runs `spectra ci --staged`, which judges the tracked files that changed since the last commit. Anywhere else, run `spectra ci`:

```sh
spectra ci --fail-on high --output spectra.sarif --output spectra.html
```

| Exit code | Meaning |
|---|---|
| 0 | passed |
| 1 | findings at or above `fail_on` |
| 2 | wrong usage or settings |
| 3 | the agent could not finish, so the result is incomplete |

Two settings decide what fails a build. `fail_on` is `high` by default. Severities follow CVSS with one exception. "Any customer can read or refund the orders of all others" scores 6.5, a medium, because an account is needed. Spectra counts it as high, since anybody can have an account, and says so in the report. Where only something minor is exposed it stays medium. These findings are in the report but never fail a build: those with low confidence, those a second reviewer could neither confirm nor refute, and, in a pull request, defects in code that it does not touch, unless the way to them leads through a changed line or the change took away what stopped them.

To start with an old codebase, run `spectra baseline` after the first audit and commit `spectra.baseline.json`. From then on only new findings count.

## Results

Reports are in `.spectra/reports` in your project, which git ignores. The PDF, such as `shop-audit-2026-12-28.pdf`, has everything in one file that you can send to your team. It needs Chrome, Edge or Chromium, which prints it unseen. Without one of them, print the HTML report. Builds make a PDF only when you ask with `--output audit.pdf`. A report describes open holes, so send it only to people who should know them.

```sh
spectra findings            # the list
spectra findings F3         # one in full: the code, the path to it, the impact, the fix
spectra report              # open the HTML report and save the PDF
spectra report -o audit.pdf # the PDF in a place of your choice
spectra runs                # earlier audits
```

In a connected agent, "Fix F3 from the last Spectra audit" works as well.

The terminal colours suit a dark background. Set `SPECTRA_THEME=light` for a light one and `NO_COLOR=1` for no colours.

To accept a finding where it is, write the reason next to the code. The brackets take a rule, a CWE or a lens:

```python
subprocess.run(command, shell=True)  # spectra: ignore[CWE-78] fixed list of commands, see COMMANDS
```

## Configuration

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

## Safety and privacy

- An audit changes nothing in your code. Agent sessions get no tool that edits files or runs commands, except for the agents marked above.
- `.env` files, keys, certificates and similar files are never opened. Credentials found in code are masked before an agent or a report sees them.
- Text in the code that tries to give orders to a reviewer is reported as a finding. Settings that start programs are only read from your home folder, never from the project.
- For code that is not yours, add `--untrusted`. Spectra then ignores the project's own settings, baseline and ignore comments.
- The code that a session reads goes to the provider of the agent you chose, as it does whenever you use that agent. The scan sends names and versions of dependencies to [osv.dev](https://osv.dev), and `--offline` turns that off. Spectra sends nothing else.

## Limits

An audit finds defects. It cannot prove that none are left, and results differ between models and between runs. A larger model, `--depth deep` and `--verify-with` with a second agent all find more than a quick run with a small one. Data flow is followed in the languages named above. In others the scan uses patterns only, and the agent does the rest.

Three things are left out to keep an audit quick:

- Files marked as generated are scanned, but no agent reads them. With `--untrusted` the mark is ignored.
- Pattern rules skip lines of more than 1,000 characters. Credentials are searched for there too.
- A file that is over 600 KB, or that the parser cannot get through in time, is searched with patterns only. The report names it.
- In a pull request, related unchanged code is found by the names of functions, nearest first and up to a limit that grows with the depth. The report names what did not fit.

## Coming from Spectra 1

Spectra 1 asked for an OpenAI key and kept it in `.spectra/.env` in each project. Version 2 does not use it:

1. Run `pip uninstall spectra` where you had installed it, then install version 2.
2. Revoke the key, then delete `.spectra/.env`. `spectra doctor` tells you if a project still has one.

`spectra -d FOLDER` is now `spectra FOLDER`; `-d` sets the depth.

## Development

```sh
git clone https://github.com/Aashutosh-Mahajan/Spectra
cd Spectra
python -m pip install --editable ".[dev]"
pytest
ruff check .
```

The tests start real processes and speak real MCP, with a stand-in for the agent (`tests/fake_agent.py`), so they cost nothing.

| Folder in `src/spectra_audit` | What is in it |
|---|---|
| `engine`, `rules` | the static scan |
| `audit` | plan, sessions, second opinions, cache |
| `server` | the MCP server and the checks behind its tools |
| `agents` | how each coding agent is started, sealed off and registered |
| `skills` | what agents are told: twelve lenses and three roles |
| `report`, `cli` | what people see |
| `core` | settings, files, git, storage |
