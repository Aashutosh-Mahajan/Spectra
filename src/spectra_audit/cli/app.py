"""The ``spectra`` command.

Only light modules are imported here. What a command needs is imported when it
runs, so that help appears at once and the MCP server starts quickly.
"""

from __future__ import annotations

import errno
import os
import sys

import click

from spectra_audit import __version__
from spectra_audit.cli import audit, reference, results, setup
from spectra_audit.cli.common import STOPPED, USAGE
from spectra_audit.cli.help import Group
from spectra_audit.cli.look import BAD, Look
from spectra_audit.core import config

CRASHED = 70
LEFT = 141        # what a shell reports for a program whose reader has gone


@click.group(cls=Group, invoke_without_command=True, context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "-V", "--version", message="spectra %(version)s")
@click.pass_context
def cli(ctx: click.Context) -> int | None:
    ctx.obj = Look()
    return ctx.invoke(audit.audit) if ctx.invoked_subcommand is None else None


for section, module in (("Audit", audit), ("Results", results), ("Setup", setup), ("Reference", reference)):
    for entry in module.COMMANDS:
        cli.add_command(entry)
    cli.sections[section] = [entry.name for entry in module.COMMANDS]


def _encodings() -> None:
    """Never fail over a character: files and pipes get UTF-8, whatever the system's old code page is."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and not stream.isatty():
            stream.reconfigure(encoding="utf-8", errors="replace")


def _expected() -> tuple[type[Exception], ...]:
    """Errors about the person's input or machine, not about Spectra."""
    from spectra_audit.agents.connect import ConnectError
    from spectra_audit.core.git import GitError
    from spectra_audit.core.paths import PathError
    from spectra_audit.report.pdf import PdfError
    from spectra_audit.skills import SkillError

    return (config.ConfigError, ConnectError, GitError, PathError, PdfError, SkillError)


def main(argv: list[str] | None = None) -> None:
    """Entry point. Turns every way of ending into an exit code and, if needed, one clear sentence."""
    _encodings()
    look = Look()
    try:
        # On Windows, click would replace a pattern such as `--exclude "tests/**"` by the files it matches.
        code = cli.main(args=argv, prog_name="spectra", standalone_mode=False, windows_expand_args=False)
        sys.exit(code if isinstance(code, int) else 0)
    except (click.Abort, KeyboardInterrupt):
        look.err.print()
        sys.exit(STOPPED)
    except click.ClickException as exc:
        look.note(exc.format_message(), BAD)
        sys.exit(exc.exit_code)
    except Exception as exc:
        # The reader has seen enough, as with `| head`. Windows calls that an invalid argument.
        if isinstance(exc, BrokenPipeError) or (os.name == "nt" and type(exc) is OSError and exc.errno == errno.EINVAL
                                                and exc.filename is None):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            sys.exit(LEFT)
        if isinstance(exc, _expected()):
            look.note(str(exc), BAD)
            sys.exit(USAGE)
        if os.environ.get("SPECTRA_DEBUG"):
            raise
        _crashed(look, exc)
        sys.exit(CRASHED)


def _crashed(look: Look, exc: Exception) -> None:
    import traceback

    log = config.user_dir() / "crash.log"
    try:
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(f"spectra {__version__}, Python {sys.version}\n\n{''.join(traceback.format_exception(exc))}", "utf-8")
        where = f"The details are in {log}."
    except OSError:
        where = "Set SPECTRA_DEBUG=1 to see the details."
    look.note(f"Spectra has a bug: {type(exc).__name__}: {exc}. {where} Please report it at "
              "https://github.com/Aashutosh-Mahajan/Spectra/issues", BAD)
