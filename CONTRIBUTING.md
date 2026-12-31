# Contributing

Bug reports, ideas and pull requests are welcome.

## Report a problem

[Open an issue](https://github.com/Aashutosh-Mahajan/Spectra/issues/new/choose) and add the output of `spectra doctor`. Remove code, keys and findings that others should not see: issues are public. For a weakness in Spectra itself, follow [SECURITY.md](SECURITY.md) instead.

### Labels

The form you choose sets the first labels. Maintainers add the rest.

| Label | Meaning |
|---|---|
| `triage` | new, nobody has looked at it yet |
| `needs info` | waits for an answer from the person who opened it |
| `bug`, `enhancement`, `documentation` | what kind of change it needs |
| `finding` | a missed defect, a false alarm or a wrong severity |
| `agent support` | about one coding agent |
| `breaking change` | people have to change something when they update |
| `area: scan`, `area: audit`, `area: agents`, `area: report`, `area: cli`, `area: ci` | the part of Spectra |
| `good first issue`, `help wanted` | a good place to start |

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
- Write `Closes #12` in the description when it settles an issue.
- Your change comes under the [MIT license](LICENSE) of the project.
- Add a test that fails without your change.
- `pytest` and `ruff check .` have to pass. The build repeats them on Windows, macOS and Linux.
- Change the documents together with the behaviour. `tests/test_docs.py` checks their commands, options, settings and links.
- Do not read the sealed projects in `bench` or their keys while working on what Spectra finds. [bench/README.md](bench/README.md) explains why.

## Release a version

For maintainers. A version on PyPI cannot be replaced, only followed by a new one.

1. Set the version in `src/spectra_audit/__init__.py` and, twice, in `server.json`. Describe the changes in [CHANGELOG.md](CHANGELOG.md).
2. Push to `main` and wait for the build to pass.
3. Publish a release on GitHub whose tag is the version with a `v`, such as `v2.0.1`.

The [release workflow](.github/workflows/release.yml) tests the package, puts it on PyPI and moves the tag `v2`.

Be respectful and stay with the subject. Comments that attack people are removed.
