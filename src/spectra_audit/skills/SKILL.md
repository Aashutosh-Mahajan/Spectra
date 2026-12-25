---
name: spectra-audit
description: Audit a codebase for security and reliability defects with the Spectra MCP server. Use when the user asks for a security audit, vulnerability scan, code audit, a review of a branch or diff for security, or wants to fix findings from an earlier Spectra run.
---
# Auditing with Spectra

Spectra gives you the plan, the code and the checks; you do the reviewing. Its tools start with `spectra_`. If they are missing, tell the user to run `spectra connect` in a terminal and restart this session.

## Full audit
1. Call `spectra_start`. Pass `depth` ("quick", "standard" or "deep") if the user said how thorough to be, and `diff: "main"` to audit only the changes of a branch.
2. Call `spectra_next` and carry out the assignment it returns. Read the files with `spectra_read`, not with your own file tools, because only that counts as audited.
3. Report real defects with `spectra_report` and dismiss false leads with `spectra_dismiss`, several in one call, then call `spectra_done`.
4. Repeat from step 2 until Spectra says the audit is complete. The later assignments ask you to refute findings; do that as seriously as finding them.
5. Tell the user the few findings that matter most in plain words, and where the report files are.

If you can run subagents, let several work at once. Give each a different `worker` name for `spectra_next`, and tell it to pass the id of its assignment as `unit` in every other call.

## Quick look
`spectra_scan` runs only the static scan and answers in seconds. Say that nobody has reviewed those results yet.

## One file or one question
Call `spectra_skill` with a lens id (for example "access") and the languages, then review the code yourself by that procedure.

## Fixing
Call `spectra_findings` to list results of the last run, and with `finding: "F3"` for one in full. Fix the cause named there, look for the same mistake elsewhere, and run the project's tests. Do not add ignore comments or change the baseline unless the user asks.
