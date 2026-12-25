"""A stand-in for a coding agent. It talks to the MCP server like a real one and follows a script instead of a model.

    python fake_agent.py CONFIG MODEL

CONFIG is an ``mcpServers`` file. MODEL picks the behaviour.
"""

import json
import os
import re
import subprocess
import sys
import time


class Client:
    def __init__(self, config: str) -> None:
        with open(config, encoding="utf-8") as file:
            server = json.load(file)["mcpServers"]["spectra"]
        self.process = subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.count = 0
        self.entries: list[str] = []
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                "clientInfo": {"name": "fake", "version": "1"}})
        self.send({"method": "notifications/initialized"})

    def send(self, message: dict) -> None:
        self.process.stdin.write((json.dumps({"jsonrpc": "2.0", **message}) + "\n").encode())
        self.process.stdin.flush()

    def ask(self, method: str, params: dict) -> dict:
        self.count += 1
        self.send({"id": self.count, "method": method, "params": params})
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise SystemExit("the server went away")
            reply = json.loads(line)
            if reply.get("id") == self.count:
                return reply["result"]

    def tool(self, name: str, **arguments) -> str:
        result = self.ask("tools/call", {"name": f"spectra_{name}", "arguments": arguments})
        text = result["content"][0]["text"]
        if result.get("isError") and name != "done":
            raise SystemExit(f"{name}: {text}")
        if cut := re.search(r'\n\n\[This \w+ goes on: .*ticket "(p\d+)".*\]$', text):
            return text[:cut.start()] + "\n\n" + self.tool("more", ticket=cut.group(1))
        return text


def hunt(client: Client, brief: str) -> None:
    targets = json.loads(re.search(r"spectra_read\((\[.*?\])\)", brief).group(1))
    rest = [client.tool("read", targets=[t]) for t in targets]
    leads = [{"candidate": lead, "reason": f"The value at {place} comes from a constant in the same file."}
             for lead, place in re.findall(r"^- (S\d+) \[\w+\] (\S+) ", brief.split("## Already recorded")[0], re.MULTILINE)]
    if leads:
        client.tool("dismiss", candidates=leads)
    routes = brief.partition("## Entry points to account for")[2].partition("\n## ")[0]
    client.entries = [f"{place} - anybody can call it in this test" for place in re.findall(r"^- (\S+:\d+) ", routes, re.MULTILINE)]
    path = targets[0].split(":")[0]
    number, code = next((int(n), c) for n, c in re.findall(r"^\s*(\d+)[ |:\t]+(\S.*)$", rest[0], re.MULTILINE) if len(c) > 8)
    client.tool("report", defects=[{
        "title": f"Made-up defect in {path}", "lens": re.search(r"lens id: ([\w-]+)", brief).group(1), "cwe": "CWE-862",
        "file": path, "line": number, "code": code, "description": "The stand-in reports the first line of every file it is given.",
        "scenario": "A tester runs the stand-in agent against a sample project.", "impact": "The test sees a finding.",
        "fix": "Nothing to fix, this is a test.", "cvss": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}])


def verify(client: Client, brief: str, contrary: bool) -> None:
    for section in re.split(r"^### ", brief, flags=re.MULTILINE)[1:]:
        finding, path, line = re.match(r"([FS]\d+) .*\nLocation: ([^:\n]+):(\d+)", section).groups()
        disputed = "A first reviewer dismissed this" in section
        client.tool("read", targets=[path])
        client.tool("verdict", verdicts=[{
            "finding": finding, "verdict": "refuted" if disputed and not contrary else "confirmed",
            "evidence": [f"{path}:{line} - this line"],
            "reason": "Followed the line from its caller to its effect and looked for what stops it on the way."}])


def main() -> int:
    config, model = sys.argv[1], (sys.argv[2:] or [""])[0]
    if model == "login":
        print(json.dumps({"type": "result", "is_error": True, "result": "Invalid API key. Please run /login"}))
        return 1
    if model == "limit":
        print("You've hit your usage limit. It resets at 5pm.", file=sys.stderr)
        return 1
    if model == "busy":
        print(json.dumps({"type": "error", "message": "API Error: 529 Overloaded"}))
        return 1
    if model == "filtered":
        print(json.dumps({"type": "result", "is_error": True, "result": "This request appears to be violating our Usage Policy"}))
        return 1
    if model == "lazy":
        print(json.dumps({"type": "result", "result": "All good!"}))
        return 0
    if model == "crash":
        print("Segmentation fault", file=sys.stderr)
        return 139
    if model == "flaky":
        mark = os.path.join(os.environ["SPECTRA_HOME"], "flaky")
        if not os.path.exists(mark):
            open(mark, "w").close()
            return 1
    client = Client(config)
    brief = client.tool("next")
    if model == "early":
        return 0
    if model == "prose":
        print("The route has no check, so authentication failed to protect it.")
        return 0
    if model == "hang":
        time.sleep(600)
    if "## Read all of these" in brief:
        hunt(client, brief)
    elif "## Findings to refute" in brief:
        verify(client, brief, model == "contrary")
    else:
        client.tool("findings")
        client.tool("summary", overview="word " * 40, priorities=["Fix the first finding."])
    client.tool("done", notes="The stand-in read everything it was given.", entry_points=client.entries)
    print(json.dumps({"type": "result", "result": "DONE", "total_cost_usd": 0.01,
                      "usage": {"input_tokens": 10, "cache_read_input_tokens": 90, "output_tokens": 7}}))
    sys.stdout.flush()
    if model == "linger":
        time.sleep(600)
    client.process.stdin.close()
    client.process.wait(20)
    return 0


if __name__ == "__main__":
    sys.exit(main())
