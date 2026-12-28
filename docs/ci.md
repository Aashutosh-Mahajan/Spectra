# Spectra in CI

[Back to the README](../README.md)

## GitHub

`spectra init --ci github` writes a complete workflow. A pull request is judged by what it changes and what that can break, the main branch as a whole. The important part:

```yaml
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: Aashutosh-Mahajan/Spectra@main
        with:
          fail-on: high
```

The workflow that `spectra init` writes names `Spectra@v2`. That tag is not published yet, so change it to `Spectra@main` for now. To keep a build on one version, write the full commit id there instead.

That is the static scan: no key, no cost, about a minute. Findings show up as annotations in the pull request and under Security > Code scanning. With an agent the change is also read, together with the unchanged code that uses it or that it uses. That finds the defects in logic and permissions that no scanner sees, such as a helper that lost its check and now opens every route that calls it:

```yaml
      - uses: Aashutosh-Mahajan/Spectra@main
        with:
          fail-on: medium
          agent: claude
          model: sonnet
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

GitHub gives no secrets to pull requests from forks. If you accept those, keep the step without an agent for them and give the one with an agent this condition: `if: github.event.pull_request.head.repo.fork != true`. [action.yml](../action.yml) describes all inputs and outputs.

## GitLab, commit hooks and other builds

`spectra init --ci gitlab` and `spectra init --ci pre-commit` print what to add there. Both name version 2, which is not published as a tag yet: write `main` in place of `v2` for GitLab, and a full commit id in place of `v2.0.0` for the commit hook. The commit hook runs `spectra ci --staged`, which judges the tracked files that changed since the last commit. Anywhere else, run `spectra ci`:

```sh
spectra ci --fail-on high --output spectra.sarif --output spectra.html
```

| Exit code | Meaning |
|---|---|
| 0 | passed |
| 1 | findings at or above `fail_on` |
| 2 | wrong usage or settings |
| 3 | the agent could not finish, so the result is incomplete |

## What fails a build

Two settings decide what fails a build. `fail_on` is `high` by default. Severities follow CVSS with one exception. "Any customer can read or refund the orders of all others" scores 6.5, a medium, because an account is needed. Spectra counts it as high, since anybody can have an account, and says so in the report. Where only something minor is exposed it stays medium. These findings are in the report but never fail a build: those with low confidence, those a second reviewer could neither confirm nor refute, and, in a pull request, defects in code that it does not touch, unless the way to them leads through a changed line or the change took away what stopped them.

## Start with an old codebase

To start with an old codebase, run `spectra baseline` after the first audit and commit `spectra.baseline.json`. From then on only new findings count.
