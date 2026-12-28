# Supported agents

[Back to the README](../README.md)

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

## Good to know

- **Tested for real:** Claude Code 2.1, Codex 0.162 and Antigravity 1.6, on Windows. The others follow the documentation of their makers and have not been tried with the real program. If one does not work, please [open an issue](https://github.com/Aashutosh-Mahajan/Spectra/issues) with the output of `spectra doctor`.
- **Gemini CLI** no longer accepts personal Google accounts. Use Antigravity, or an API key.
- **Amp and Kimi CLI** cannot be kept from running commands, and code can contain instructions for them. Spectra asks before it uses them, or needs `--allow-open-agent`.

## Add your own agent

Any other agent that runs from a command and speaks MCP can be added in `~/.spectra/config.toml`:

```toml
[agents.mine]
name = "My agent"
command = ["my-agent", "--mcp-config", "{config}", "--model", "{model}", "{prompt}"]
models = ["large", "small"]
secrets = ["MY_AGENT_KEY"]    # environment variables it may see
```

`{config}` is the path of a JSON file with an `mcpServers` table. Such an agent counts as one that can run commands, unless you add `isolation = "sealed"` (it has only Spectra's tools) or `"fenced"` (it refuses all others).
