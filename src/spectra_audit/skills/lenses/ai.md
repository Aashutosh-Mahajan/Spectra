---
id: ai
name: AI & agents
order: 11
hue: "#c86bff"
summary: Language-model features (prompt injection, tools, retrieval, output handling)
kinds: [source, config]
strong: '(?i)\b(?:openai|anthropic|claude|gemini|langchain\w*|langgraph|llama_?index|litellm|ollama|transformers|chat\.completions|messages\.create|generateText|streamText|tool_calls?|function_call\w*|system_prompt|vectorstore|embeddings?|similarity_search|mcp|McpServer|FastMCP|bedrock|vertexai|huggingface\w*)\b'
weak: '(?i)\b(?:prompt|completion|agent|retriev\w*|rag|chunk\w*|token_?limit|max_tokens|temperature|model)\b'
paths: '(?i)(ai|llm|agent|prompt|chat|rag|embedding|vector|mcp|assistant|copilot|completion)'
need: strong
---
## Mission
Find what someone can make the application do by writing text that a model reads.

## Procedure
1. List every source of text that enters a prompt: the user, web pages, files, emails, tickets, database rows, tool results, earlier turns, retrieved chunks. Mark the ones another person can write.
2. List every effect of model output: tools it may call, code or SQL that runs, HTML that renders, messages that go out, decisions that are stored.
3. Join the two lists. The core question: can text written by A make the model act with B's rights or send B's data somewhere? Instructions in the prompt ("ignore malicious input") are not a control.
4. For each tool: which identity does it use, are arguments checked in code, can the model choose the user, tenant, path, URL or query, and does a person approve irreversible actions?
5. Data leaving: links and images rendered from model output (the URL can carry data), web requests, emails, tool arguments sent to third parties.
6. Retrieval: is access checked for the asking user at query time, are tenants separated in the index, who can add documents?
7. Limits: who pays for long input, loops of tool calls, or an endpoint without login that calls a paid model?
8. Secrets and personal data in prompts, traces, evaluation logs or shared memory.

## Patterns
### python
- `exec`, `eval` or `PythonREPL` on output; `allow_dangerous_*` flags; SQL agents with a write-enabled user; `trust_remote_code=True`; `torch.load` on downloaded files; f-strings that place user text in the system message.
- `json.loads(reply)` used without validating the fields that pick an account, a path or an amount.
### javascript
- `dangerouslyAllowBrowser`, a provider key in the client bundle, tools whose `execute` trusts model-chosen ids, Markdown rendering of replies with raw HTML or remote images, routes that proxy to a model without login or rate limit, the client sending its own system prompt or message history.
### yaml
- Agent or MCP configurations that grant a shell or whole-disk access, tokens in plain text, servers fetched with `@latest`.
### json
- MCP server entries with secrets inline or remote servers over HTTP.

## Not findings
- A user steering their own chat into saying odd things, with no effect beyond that chat.
- Wrong or biased answers. Missing "prompt hardening" as such.
- Tools that only read data the same user can already see.

## Proof
The text, where the attacker puts it, how it reaches the model, which tool or output channel carries the effect, and whose rights are used.

## Severity
- Text from a stranger leads to code execution or data theft from another user: `AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N` (8.0), more when no interaction is needed
- Provider key exposed to clients: `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L` (7.3)
- Unlimited paid calls without login: `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` (7.5)

## CWE
prompt injection 1427, output handling 1426, code from output 94, excess rights 269, exposed data 200, missing authorization 862, unlimited resources 770, unsafe model file 502
