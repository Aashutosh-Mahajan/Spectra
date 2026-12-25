---
id: pipeline
name: Pipeline & supply chain
order: 10
hue: "#9a78ff"
summary: CI/CD workflows, build scripts, releases and dependencies
kinds: [ci, manifest, infra, source, config]
langs: [yaml, json, toml, shell, powershell, make, dockerfile, groovy, text, xml, gomod, ruby, python, javascript]
strong: '(?i)\b(?:runs-on|workflow_\w+|pull_request_target|uses:|secrets\.|GITHUB_TOKEN|npm\s+publish|twine|docker\s+push|postinstall|preinstall|extra-index-url|registry[=.-]|cmdclass|build-system|Jenkinsfile|pipeline\s*\{|stages:|before_script)\b'
weak: '(?i)\b(?:curl|wget|install|download|checksum|sha256|version|dependencies|devDependencies|script|deploy|release|artifact|cache|token)\b'
paths: '(?i)(^\.github/|gitlab-ci|jenkins|circleci|azure-pipelines|buildkite|makefile|scripts?/|ci/|release|publish|install|setup\.(py|cfg)|package\.json|pyproject|requirements|\.npmrc|dependabot|renovate)'
always: [ci, manifest]
need: anchor
---
## Mission
Find ways for someone without write access to change what gets built, published or deployed, or to read the secrets used on the way.

## Procedure
1. For each workflow note: what starts it, who can cause that, which token permissions and secrets it holds, and whose code it runs.
2. Untrusted code with privileges: `pull_request_target`, `workflow_run`, `issue_comment` or a self-hosted runner that checks out, installs, builds or tests a contributor's commit. Installing is running: `npm ci`, `pip install .`, `make` and test configuration all execute repository code.
3. Untrusted text in scripts: titles, branch names, commit messages, labels and inputs placed in `run:` through `${{ }}`.
4. Hand-offs between jobs: artifacts, caches and outputs written by an untrusted job and used by a trusted one.
5. Conditions: `if:` checks that compare a name anyone can choose, `contains(github.event.comment.body, '/deploy')` without checking who wrote it, environments without required reviewers.
6. Publishing: who can start a release, are long-lived tokens used where short-lived identity works, does the cloud trust policy pin the repository and branch?
7. Dependencies: versions that float, a lockfile that CI ignores (`npm install` instead of `npm ci`), private names that a public registry could serve, packages fetched by URL, install scripts, names one letter away from popular ones, packages imported but never declared.
8. Downloads in build scripts: fixed version and checked hash?

## Patterns
### yaml
- `permissions:` missing (the repository default may allow writing), `write-all`, `secrets: inherit`, `persist-credentials` left on before running untrusted code, third-party actions on a tag, `ACTIONS_ALLOW_UNSECURE_COMMANDS`, `$GITHUB_ENV` written from outside data.
- GitLab: `CI_DEBUG_TRACE`, protected variables on unprotected branches, `include:` from a remote URL.
- Cloud trust: `sub` patterns such as `repo:org/*` or without a branch.
### json
- `preinstall`, `postinstall` and `prepare` scripts, `git+` or `http:` dependencies, `*` and `latest` versions, `overrides` that point elsewhere.
### toml
- Several package indexes without explicit pinning, build backends from a URL, `allow-insecure-host`.
### shell
- `curl | sh`, deploy scripts that print the environment, `set -x` around secrets, `StrictHostKeyChecking=no`.
### python
- `setup.py` that downloads or runs code, imports whose package is missing from the requirements.
### dockerfile
- Base images on a moving tag used for releases, `pip install` without hashes in the release image.

## Not findings
- Actions pinned to a tag when published by GitHub itself; at most low for others.
- `pull_request` workflows from forks: they get a read-only token and no secrets unless the repository changed that.
- An old dependency without a known problem. Spectra already checks known vulnerabilities.

## Proof
Who acts, what they submit, which step runs or uses it, and which secret, token or artifact they gain.

## Severity
- Outsider runs code with write token or secrets: `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` (10.0); needs an approval or a merge: `AC:H` or `PR:L`
- Unpinned third-party action with secrets: medium. Without: low.

## CWE
code injection 94, untrusted component 829, missing integrity check 494, exposed secret 200, excess privilege 250, dependency confusion 427, unmaintained or unpinned component 1357, embedded malicious code 506
