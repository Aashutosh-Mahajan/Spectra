# Reports and findings

[Back to the README](../README.md)

Reports are in `.spectra/reports` in your project, which git ignores. The PDF, such as `shop-audit-2026-12-28.pdf`, has everything in one file that you can send to your team. It needs Chrome, Edge or Chromium, which prints it unseen. Without one of them, print the HTML report. Builds make a PDF only when you ask with `--output audit.pdf`. A report describes open holes, so send it only to people who should know them.

```sh
spectra findings            # the list
spectra findings F3         # one in full: the code, the path to it, the impact, the fix
spectra report              # open the HTML report and save the PDF
spectra report -o audit.pdf # the PDF in a place of your choice
spectra runs                # earlier audits
```

## Fix a finding

In a connected agent, "Fix F3 from the last Spectra audit" works as well.

## Colours

The terminal colours suit a dark background. Set `SPECTRA_THEME=light` for a light one and `NO_COLOR=1` for no colours.

## Accept a finding

To accept a finding where it is, write the reason next to the code. The brackets take a rule, a CWE or a lens:

```python
subprocess.run(command, shell=True)  # spectra: ignore[CWE-78] fixed list of commands, see COMMANDS
```

To accept everything that is known today, use `spectra baseline`. [Spectra in CI](ci.md#start-with-an-old-codebase) explains it.
