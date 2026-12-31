<!-- mcp-name: io.github.Aashutosh-Mahajan/spectra -->

<p align="center">
  <img src="https://raw.githubusercontent.com/Aashutosh-Mahajan/Spectra/main/docs/images/banner.png" alt="Spectra: code audits, run by your own agent" width="800">
</p>

<p align="center">
  <a href="https://github.com/Aashutosh-Mahajan/Spectra/actions/workflows/ci.yml"><img src="https://github.com/Aashutosh-Mahajan/Spectra/actions/workflows/ci.yml/badge.svg?branch=main" alt="Build status"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-5D3C64" alt="Python 3.11 or newer">
  <img src="https://img.shields.io/badge/MCP-server-9F6496" alt="MCP server">
  <img src="https://img.shields.io/badge/API_key-not_needed-BA6E8F" alt="No API key needed">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#agents">Agents</a> ·
  <a href="#in-ci">CI</a> ·
  <a href="#documentation">Documentation</a>
</p>

AI code reviews can sound certain and be wrong. Spectra makes them show their evidence: every finding has to quote your code, and a new session tries to refute the serious ones before they reach the report.

It audits a codebase for security and reliability defects with the coding agent you already use: Claude Code, Codex, Antigravity and [others](#agents). Spectra is an MCP server and a command line program around it. It plans the audit, serves the code, checks the quotes and writes the report. Your agent does the reading.

<p align="center">
  <img src="https://raw.githubusercontent.com/Aashutosh-Mahajan/Spectra/main/docs/images/demo.gif" alt="A short demo: choose an agent, findings arrive, a second session checks them, and a report is written" width="800">
</p>

- **Claims are checked.** Spectra compares the quote in a finding with the file.
- **Second opinions.** Serious findings go to a new session whose only job is to refute them.
- **No API key to enter.** Audits run on the plan or the API budget your agent already has.
- **A report you can hand over.** One PDF with a summary, every finding, the evidence and the fix.
- **A quick scan for builds.** It needs no agent and costs nothing, but it finds only known patterns. The audit is what reads the logic.

![The start screen](https://raw.githubusercontent.com/Aashutosh-Mahajan/Spectra/main/docs/images/start.png)

## Quick start

You need Python 3.11 or newer, and a coding agent that is installed and signed in.

```sh
pip install getspectra
cd your-project
spectra
```

The package is called `getspectra`, the command `spectra`. `pipx install getspectra` or `uv tool install getspectra` keeps it apart from your other packages.

Spectra asks which agent and model should do the audit, and offers to register itself inside that agent. Then it scans the project, shows how many sessions each depth takes, and starts when you say so. `spectra doctor` checks that everything is in place.

| Where | How |
|---|---|
| In a terminal | `spectra` asks, `spectra audit --agent claude --model sonnet --yes` does not |
| Inside your agent | `spectra connect` once, then say "Audit this project with Spectra" |
| In a build | `spectra ci`, or the [GitHub action](#in-ci) |

## The result

![The result of an audit in the terminal](https://raw.githubusercontent.com/Aashutosh-Mahajan/Spectra/main/docs/images/result.png)

Every scan and audit also saves its report in `.spectra/reports` as PDF, HTML, Markdown, JSON or SARIF, [as you need it](docs/reports.md).

![Pages of the PDF report](https://raw.githubusercontent.com/Aashutosh-Mahajan/Spectra/main/docs/images/report.png)

The pictures show an audit of a small shop, written with defects for this purpose.

```sh
spectra findings            # the list
spectra findings F3         # one in full: the code, the path to it, the impact, the fix
spectra report              # open the HTML report and save the PDF
```

## How it works

```mermaid
flowchart LR
  A[Scan] --> B[Plan] --> C[Hunt] --> D[Second opinions] --> E[Report]
```

| Step | What happens |
|---|---|
| Scan | Follows untrusted input through Python, JavaScript, TypeScript, Java, Go, PHP, Ruby and C#. Looks for credentials, risky configuration and vulnerable dependencies. Needs no agent. |
| Plan | Gives every file to the lenses that fit it, the riskiest first. The twelve lenses range from injection and access control to business logic and AI features. |
| Hunt | Several agent sessions read their share of the code. Each has to account for its files, the leads of the scan and the entry points. |
| Second opinions | New sessions try to refute serious findings, and look again at serious leads that were dismissed. |
| Report | Duplicates are merged, and the result is written. |

[How an audit works](docs/how-it-works.md) has the details, the three depths and the limits.

## Agents

| Spectra starts these itself | You ask for the audit inside these |
|---|---|
| Claude Code (`claude`), Codex (`codex`), Antigravity (`antigravity`), GitHub Copilot CLI (`copilot`), OpenCode (`opencode`), Kiro CLI (`kiro`), Grok Build (`grok`), Factory Droid (`droid`), Qwen Code (`qwen`), Gemini CLI (`gemini`), Amp (`amp`), Kimi CLI (`kimi`) | Cursor, Devin Desktop (Windsurf), Zed, JetBrains Junie, Cline, Claude Desktop |

Claude Code, Codex and Antigravity were tested with the real programs, on Windows. The others follow the documentation of their makers. [Supported agents](docs/supported-agents.md) describes what each can do in a session, how to sign in on a build server, and how to add your own.

## In CI

```yaml
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: Aashutosh-Mahajan/Spectra@v2
        with:
          fail-on: high
```

This is the static scan: no key, no cost. A pull request is judged by what it changes, and findings show up as annotations. With an agent, the change is also read for defects in logic and permissions. [Spectra in CI](docs/ci.md) covers that, GitLab, commit hooks and older codebases.

## Safety

- An audit changes nothing in your code.
- Agent sessions get no tool that edits files or runs commands. Two agents, Amp and Kimi CLI, cannot be restricted this way, and Spectra asks before it uses them.
- `.env` files, keys and certificates are never opened. Credentials found in code are masked.
- The code that a session reads goes to the provider of your agent. The scan sends names and versions of dependencies to [osv.dev](https://osv.dev), unless you add `--offline`. Spectra sends nothing else.

An audit finds defects. It cannot prove that none are left, and results differ between models and between runs.

## Does it find more than a plain prompt?

Not on small projects, as far as we have measured. On a test application of about 1,200 lines, one prompt holding all the code found the same defects as Spectra, for far fewer tokens. The scan without an agent found none of the ten planted defects. We have not measured larger projects yet, where the code no longer fits into one prompt. [The benchmark](bench/README.md) has every number and how to repeat it.

What Spectra adds today is the process: a record of which files were read, checked quotes, second opinions and a report.

## Documentation

| Page | What is in it |
|---|---|
| [How an audit works](docs/how-it-works.md) | the steps, depth, privacy, limits |
| [Supported agents](docs/supported-agents.md) | supported agents, sign-in, adding your own |
| [Reports and findings](docs/reports.md) | the PDF, accepting findings, colours |
| [Configuration](docs/configuration.md) | `spectra.toml`, your own lenses |
| [Spectra in CI](docs/ci.md) | GitHub, GitLab, commit hooks, baseline |
| [Memory use](docs/memory.md) | measurements and how to repeat them |
| [Benchmark](bench/README.md) | how Spectra is compared with a plain review |
| [Changelog](CHANGELOG.md) | what changed |

`spectra --help` lists all commands, and `spectra audit --help` explains one.

## Coming from Spectra 1

Spectra 1 asked for an OpenAI key and kept it in `.spectra/.env` in each project. Version 2 does not use it:

1. Run `pip uninstall spectra` where you had installed it, then install version 2.
2. Revoke the key, then delete `.spectra/.env`. `spectra doctor` tells you if a project still has one.

`spectra -d FOLDER` is now `spectra FOLDER`; `-d` sets the depth.

## Contributing

Problems and ideas are welcome as [issues](https://github.com/Aashutosh-Mahajan/Spectra/issues). [CONTRIBUTING.md](CONTRIBUTING.md) explains how to set up the project and send a change, [SECURITY.md](SECURITY.md) how to report a weakness in Spectra.

## License

Spectra is free to use, change and share under the [MIT license](LICENSE).
