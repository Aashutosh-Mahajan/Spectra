# Contributing

Bug reports, ideas and pull requests are welcome.

## Report a problem

[Open an issue](https://github.com/Aashutosh-Mahajan/Spectra/issues/new/choose) and add the output of `spectra doctor`. Remove code, keys and findings that others should not see: issues are public. For a weakness in Spectra itself, follow [SECURITY.md](SECURITY.md) instead.

## Set up

```sh
git clone https://github.com/Aashutosh-Mahajan/Spectra
cd Spectra
python -m pip install --editable ".[dev]"
pytest
ruff check .
```

The tests start real processes and speak real MCP, with a stand-in for the agent (`tests/fake_agent.py`), so they cost nothing.

## Where things are

| Folder in `src/spectra_audit` | What is in it |
|---|---|
| `engine`, `rules` | the static scan |
| `audit` | plan, sessions, second opinions, cache |
| `server` | the MCP server and the checks behind its tools |
| `agents` | how each coding agent is started, sealed off and registered |
| `skills` | what agents are told: twelve lenses and three roles |
| `report`, `cli` | what people see |
| `core` | settings, files, git, storage |

## Pull requests

- Talk about larger changes in an issue first.
- Keep a pull request to one subject and say why the change is needed.
- Add a test that fails without your change.
- `pytest` and `ruff check .` have to pass. The build repeats them on Windows, macOS and Linux.
- Change the documents together with the behaviour. `tests/test_docs.py` checks their commands, options, settings and links.
- Do not read the sealed projects in `bench` or their keys while working on what Spectra finds. [bench/README.md](bench/README.md) explains why.

Be respectful and stay with the subject. Comments that attack people are removed.
