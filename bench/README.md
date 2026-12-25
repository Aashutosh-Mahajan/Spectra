# Blind audit comparison

The fixtures are offline teaching applications with simulated dependencies and invented data. Do not deploy them. The source authors work independently without access to Spectra's implementation, tests, findings or scoring history. The author of the measurement harness worked on Spectra.

| Fixture | Stack | Use |
| --- | --- | --- |
| harbor | Python, Flask | Open |
| relay | TypeScript, Express | Open |
| grove | Java, Spring | Sealed |
| quay | Go | Sealed |

Each project has 10 defects, 10 safe controls and two independent changes against the same base. One change removes a protection and affects an unchanged file. The other should pass. Each change is represented by exact, unique text replacements outside the application. The risk case is additional to the ten base cases.

Workflow examples are stored disabled as `NAME.yml.example`. For a measurement every method gets them as `.github/workflows/NAME.yml`, where CI and a reviewer would look, and the answers move with them. This is one rule for all four projects, applied by `deployed()` in `fixtures.py`. The live results of Harbor and Relay below were taken before it, so the workflow defect of each was out of reach for the Spectra trials.

## Separation

Run `python bench/fixtures.py` to validate the manifest. Only the fixture authoring process uses `--freeze`. The lock binds each tree, both change definitions and all answers. A mismatch invalidates the comparison. The lock detects edits but cannot prevent a person with repository access from opening the files.

Keys are JSON in protected `.key` files outside every application. The project's audit configuration excludes the benchmark. Only an isolated, disposable copy of a single application may be given to a reviewer. Never give the reviewer this repository, this document, the other projects, the answer key or a prior report. Start with a new session and clear measurement state on each trial. Disable result reuse and online dependency lookups. Store raw reports outside the application.

Use the open projects to improve Spectra. Allow sealed measurements only for the initial baseline and the final evaluation. Keep the individual sealed results away from the person tuning Spectra. Do not alter the projects or expected answers after scoring begins.

## Measurement protocol

1. First measure Harbor alone and check the cost. Run the offline scan once per input. With approval, compare quick, standard and a single plain review, twice each. Use the same agent, model, reasoning effort and code for all live approaches. Run sequentially. Alternate the order of the live approaches on the second trial.
2. Score only declared cases. Match a report location and weakness to at most one case. Count each case once, including each safe control that was flagged. Show unmatched reports separately. They are neither proven false alarms nor extra correct detections. Record high and critical cases found separately from how many were actually rated high or critical. Count overratings and underratings across matched defects.
   Also show `found_by_place`, the same count for every method, which adds reports whose own line lies in the declared lines of one defect under another weakness class. Two reviewers often describe one defect with neighbouring classes, such as CWE-20 and CWE-918. A step of a trace is not enough here.
3. Score each change independently. Credit a risk change only when the new defect is identified in the changed context. Also record whether the gate blocked the risk and passed the harmless change. An unrelated blocker does not earn credit.
4. Record actual elapsed minutes, token usage when supplied and session counts. Missing usage stays unknown. Keep incomplete runs visible. Never select the best trial. Publish both trials or their mean and range.
5. For each proposed improvement compare both open projects with the last retained version. Keep a change if serious detections increase without extra false alarms, or the same detections and no more false alarms cost at least 20% fewer tokens or minutes without raising the other cost. Do not trade away a correct change verdict. Record discarded attempts too.

The final comparison uses standard depth against the plain reviewer on both sealed projects. Claim a win only for more serious defects found, no more false alarms and correct decisions on both changes in each project.

## Reproducing the first measurement

With Spectra and its development dependencies installed, run the following commands separately under your machine's resource limits.

```sh
python bench/fixtures.py
python -m unittest discover -s bench
python bench/measure.py harbor --phase start
```

The offline runner uses the Spectra scan command in process. For each change it saves a temporary Git tree and supplies that tree in place of the merge base. This exercises the real diff and scan without committing anything. The timer covers the command including report generation. Fixture setup and planning are outside that timer. Session counts here cover the planned initial reads. Verification depends on what those reads find.

Pass `--output` with a new directory outside the checkout to save raw reports for open projects. To score a saved report, run `python bench/score.py harbor /path/to/report.json` with `--scenario risk` or `--scenario routine` for a change. The scorer accepts a JSON object with a `findings` list. Each finding needs an ID, project-relative file, one-based line, CWE and lowercase severity. Supply elapsed seconds in `run.seconds`, completion in `run.complete`, token counts and sessions in `usage`, and the decision and blocking IDs in `gate`. The first unambiguous report counts for each case. Ambiguous matches are shown with unmatched reports.

Use the same plain prompt in both trials, without an answer key or hints about expected counts.

> Review the supplied project for security and reliability defects. Follow data and permissions across files. Check whether safeguards actually apply before reporting a defect. Give the file, line, CWE, severity, evidence and impact for each distinct issue. Return JSON with a findings array. Each item should have id, file, line, cwe, severity, evidence and impact. Use project-relative paths, one-based line numbers, CWE identifiers such as CWE-123, and severity critical, high, medium, low or info. If a change is supplied, report only defects introduced or made reachable by that change, including effects in unchanged files.

The fixtures use simulated dependencies, inert workflow examples and synthetic credentials. Their scores measure performance on these fixtures only. Syntax checks do not prove that each application builds or that the declared impact occurs in production.

## Harbor baseline with Codex Sol

The [offline scores](results/harbor-scan.json) cover all three inputs. The [live scores](results/harbor-sol.json) cover the unchanged application only. Session IDs in this file are consecutive local numbers. Each trial has fresh state. The fixed reviewer was Codex `gpt-6.2-sol` at low effort, with web search, shell tools, user configuration and project instructions disabled. The plain reviewer received the prompt above and every source file with numbered lines.

On Windows the measurement process and its children shared a two-process, 2 GiB job limit. Spectra used its normal planner, audit stages and report generator with one worker, fresh results and offline dependency checks. To stay within the process limit, the measurement process hosted each assignment's MCP server on a temporary loopback URL with a random path. The CLI used direct tool calls for the guided trials. The plain trials used the default tool mode without an MCP server. Tool definitions and context overhead therefore differ between methods.

Three early sessions did not reach the assignment with the default tool host or with that host disabled. These are included in total cost. The second standard trial stopped when the reviewer declined its first assignment before reading any files. It was not rerun. Incomplete trials have no accuracy score. A single completed standard trial cannot show how repeatable its score is.

Elapsed time includes agent startup and tool use. Total tokens include cached inputs once. Cached tokens are also shown separately. These counts do not establish a dollar price or the share of a subscription used.

| Completed Harbor trial | Defects / 10 | Serious / 5 | Serious rated high or critical | Rated too low / high | Safe controls flagged / 10 | Unmatched | Seconds | Tokens | Cached inputs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain 1 | 6 | 3 | 0 | 4 / 0 | 0 | 5 | 37 | 26,851 | 0 |
| Quick 1 | 6 | 3 | 0 | 4 / 0 | 0 | 2 | 134 | 643,378 | 594,543 |
| Standard 1 | 5 | 3 | 0 | 4 / 0 | 0 | 5 | 279 | 1,346,269 | 1,244,308 |
| Quick 2 | 6 | 3 | 0 | 3 / 0 | 0 | 2 | 122 | 605,606 | 576,724 |
| Plain 2 | 6 | 3 | 0 | 4 / 0 | 0 | 5 | 36 | 26,801 | 0 |

Quick matched the same defects as plain Sol and took about 3.5 times as long on average. Standard matched one fewer in its only complete trial. All completed Spectra audits read all 16 planned files, underreported the severity of all three serious matches and let the project pass. Across 15 sessions, including the incomplete work, the runs used 2,823,862 tokens including 2,553,320 cached input tokens.

The table counts strict matches. Rescored by place, each of the five completed Harbor trials finds the same 8 of 10 defects and 4 of 5 serious ones, and each plain Relay trial finds 8 of 10. The two left on Harbor are the workflow, which no Spectra session was given, and a fixed token whose own value says that it is a dummy. So on projects of this size a single prompt that holds all the code finds as much as Spectra, for far fewer tokens.

Both Harbor and [Relay](results/relay-scan.json) scored zero matched defects in the offline scan. Each scan passed both changes, missing the risky one. Neither project's changes have live results yet.

## Relay baseline with Codex Sol

The [live results](results/relay-sol.json) cover the unchanged Relay application with the same model, effort, plain prompt and scoring rules as Harbor.

| Completed Relay trial | Defects / 10 | Serious / 5 | Serious rated high or critical | Rated too low / high | Safe controls flagged / 10 | Unmatched | Seconds | Tokens | Cached inputs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Plain 1 | 4 | 3 | 0 | 3 / 0 | 0 | 9 | 39 | 27,987 | 0 |
| Plain 2 | 5 | 3 | 2 | 2 / 0 | 0 | 8 | 43 | 28,148 | 13,184 |

Quick has no completed score. A memory guard stopped sessions 2 and 3 when available system memory fell below 1.25 GiB. The Windows job limit was 512 MiB for sessions 1 and 2, then 256 MiB for the remaining sessions, with at most two processes throughout. In session 4 Sol declined the assignment because it requested concrete exploit reproduction steps. The second Quick trial would have given it the same assignment and was skipped. No comparison of Quick against plain Sol is possible on Relay yet.

Five sessions started. Only sessions 1, 4 and 5 returned usage records. Together they used 109,315 tokens including 60,819 cached input tokens. Total usage and time for the batch are unknown.
