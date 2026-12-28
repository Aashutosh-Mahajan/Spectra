# Security policy

## Supported versions

| Version | Gets fixes |
|---|---|
| 2.x | yes |
| 1.x | no |

## Report a weakness

Please do not describe a weakness in a public issue. [Open an issue](https://github.com/Aashutosh-Mahajan/Spectra/issues) that only asks for a private way to reach the maintainer, without details. You will get one, and can send there:

- the version (`spectra --version`) and your operating system
- the steps to repeat it, with a small made-up project if possible
- what somebody could do with it

## What counts

Of most interest are ways for audited code to harm the person who audits it:

- code or text in a project that makes Spectra run a command, or changes files outside of its own folders
- a way out of the folder of an audit session, or around the tools that a session is allowed
- `.env` files, keys or credentials that reach an agent, a report or the network
- a report that runs script from the audited code

A defect that Spectra misses, or a false alarm, is not a weakness in Spectra. Report those as normal issues.

[How an audit works](docs/how-it-works.md#safety-and-privacy) describes what Spectra protects and what it sends where.
