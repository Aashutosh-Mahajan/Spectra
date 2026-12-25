"""Files and snippets ``spectra init`` hands out."""

REPOSITORY = "https://github.com/Aashutosh-Mahajan/Spectra"

GITHUB = """\
# Judges every pull request by what it changes, and the whole project on main.
name: Spectra

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      security-events: write   # puts the findings under Security > Code scanning
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0       # needed to compare a pull request with its base
          persist-credentials: false

      - uses: Aashutosh-Mahajan/Spectra@v2   # spectra: ignore[gha-unpinned-action] follows the 2.x releases
        with:
          fail-on: high        # critical, high, medium, low, info or never
          # Without an agent this is the static scan: no key, no cost, about a minute.
          # An agent also reads the change and finds defects in logic and permissions:
          # agent: claude
          # model: sonnet
        # env:
        #   ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
"""

GITLAB = f"""\
spectra:
  image: python:3.12-slim
  variables:
    GIT_DEPTH: "0"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  before_script:
    - apt-get update -qq && apt-get install -y -qq --no-install-recommends git
    - pip install --quiet "spectra-audit @ git+{REPOSITORY}@v2"
  script:
    - spectra ci --output spectra.html --output spectra.sarif
  artifacts:
    when: always
    paths: [spectra.html, spectra.sarif]
"""

PRE_COMMIT = f"""\
repos:
  - repo: {REPOSITORY}
    rev: v2.0.0
    hooks:
      - id: spectra
"""
