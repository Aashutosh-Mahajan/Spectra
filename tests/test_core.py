"""Paths, inventory, store, settings and git helpers."""

import os
import subprocess
import sys
import threading
import time

import pytest
from conftest import write_tree

from spectra_audit.core import config, git, paths, programs, store, text
from spectra_audit.core.cvss import base_score, level, raised, unusual
from spectra_audit.core.inventory import build
from spectra_audit.core.models import FileInfo, Finding, Step, Target, Unit, fingerprint, order

PROTECTED = [".env", ".env.local", ".env.production", ".env.staging", ".env.development", ".env.test", ".env.prod", ".env.dev", ".env.secrets", ".env.vault", ".env.sample", ".env.example", ".envrc", ".envfile", "custom.env", "app.env", "prod.env", "env.json", "env.yaml", "env.yml", "backend/.env", "config/sub/.env.production", "docker/app.env", "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml", "secrets.ini", "secrets.xml", "secret.json", "secret.yaml", "credentials.json", "credentials.yaml", "credentials.yml", "credential.json", "my_credentials.json", "service_account.json", "service-account.json", "serviceaccount.json", "my-firebase-adminsdk-12345.json", "google-services.json", "GoogleService-Info.plist", "client_secret.json", "client_secrets.json", "oauth-credentials.json", "local.settings.json", "appsettings.Development.json", "appsettings.Production.json", "appsettings.Local.json", "appsettings.Secrets.json", "master.key", "credentials.yml.enc", "auth.json", ".netrc", ".htpasswd", ".npmrc", ".pypirc", ".git-credentials", "terraform.tfvars", "terraform.tfvars.json", "vars.tfvars", "terraform.tfstate", "terraform.tfstate.backup", ".vault-token", "passwords.kdbx", "client.ovpn", "server.key", "private.key", "cert.pem", "ca.crt", "bundle.cer", "identity.p12", "identity.pfx", "client.pkcs12", "server.der", "app.keystore", "truststore.jks", "app.truststore", "putty.ppk", "id_rsa", "id_rsa.pub", "id_ecdsa", "id_ed25519", "id_ed25519.pub", "id_dsa", ".ssh/id_rsa", "certs/private.key", ".spectra/config.json", ".spectra/.env", ".aws/credentials", ".aws/config", ".kube/config", "kubeconfig", ".kubeconfig", ".docker/config.json", ".dockercfg", ".bash_history", ".zsh_history", ".sh_history", ".psql_history", ".mysql_history", ".sqlite_history"]
READABLE = ["src/App.tsx", "src/components/Header.jsx", "backend/main.py", "backend/routes/auth_routes.py", "backend/services/token_manager.py", "backend/security_agent.py", "backend/models.py", "package.json", "requirements.txt", "Dockerfile", "docker-compose.yml", "README.md", "appsettings.json", "environment.ts", "services/user_service.go", "src/lib/crypto_utils.rs"]


@pytest.mark.parametrize("path", PROTECTED)
def test_protected(path):
    assert paths.is_protected(path) and paths.is_protected(path.replace("/", "\\"))


@pytest.mark.parametrize("path", READABLE)
def test_readable(path):
    assert not paths.is_protected(path)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src/app.py").write_text("a\nb\nc\nd\n", "utf-8")
    (root / ".env").write_text("KEY=1", "utf-8")
    (root / "node_modules/x").mkdir(parents=True)
    (root / "node_modules/x/i.js").write_text("x", "utf-8")
    (root / "logo.png").write_bytes(b"\x89PNG\0\0")
    (tmp_path / "outside.txt").write_text("secret", "utf-8")
    return root


def test_resolve_inside(repo):
    assert paths.resolve_inside(repo, "./src/app.py").name == "app.py"
    assert paths.resolve_inside(repo, "src\\app.py").name == "app.py"
    assert paths.resolve_inside(repo, str(repo / "src/app.py")).name == "app.py"
    for bad in ("../outside.txt", "src/../../outside.txt", str(repo.parent / "outside.txt"), ".env", "src/../.env", "",
                "a\0b"):
        with pytest.raises(paths.PathError):
            paths.resolve_inside(repo, bad)


def test_links_cannot_leave_the_project(repo):
    try:
        (repo / "src/link.txt").symlink_to(repo.parent / "outside.txt")
        (repo / "src/key.txt").symlink_to(repo / ".env")
    except OSError:
        pytest.skip("this account may not create links")
    for name in ("src/link.txt", "src/key.txt"):
        with pytest.raises(paths.PathError):
            paths.resolve_inside(repo, name)


@pytest.mark.parametrize("make_git", [False, True])
def test_inventory(repo, make_git):
    if make_git:
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "add", "-A", "-f"], cwd=repo, check=True, capture_output=True)
    found = build(repo)
    assert list(found.files) == ["src/app.py"] and found.files["src/app.py"].lines == 4
    assert found.protected == [".env"] and found.protected_tracked == ([".env"] if make_git else [])
    assert found.skipped["binary"] == 1
    assert list(build(repo, include=["node_modules/**"]).files) == ["node_modules/x/i.js", "src/app.py"]
    assert list(build(repo, exclude=["src/**"]).files) == []
    assert list(build(repo, only=["src"]).files) == ["src/app.py"]
    narrow = build(repo, only=["docs/**"])
    assert not narrow.files and narrow.skipped["outside your selection"] and narrow.protected == [".env"]


def test_files_that_were_deleted_but_not_committed_yet_do_not_count(repo):
    for command in (["init", "-q"], ["add", "-Af"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]):
        subprocess.run(["git", *command], cwd=repo, check=True, capture_output=True)
    for name in ("src/app.py", ".env", "logo.png"):
        (repo / name).unlink()
    found = build(repo)
    assert not found.files and not found.protected and not found.protected_tracked
    assert dict(found.skipped) == {"third-party code": 1}


def test_globs():
    assert paths.glob_match("a/b/c.py", "*.py") and paths.glob_match("a/b/c.py", "a/**")
    assert paths.glob_match("a/b/c.py", "a/b") and not paths.glob_match("a/b/c.py", "b/*.py")
    assert paths.glob_match("x/c.ts", "x/*.{js,ts}")


def test_changed_lines(repo):
    def run(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=repo, check=True,
                       capture_output=True)
    run("init", "-q", "-b", "main")
    run("add", "src")
    run("commit", "-qm", "one")
    (repo / "src/app.py").write_text("a\nB\nc\nd\ne\n", "utf-8")
    (repo / "src/new.py").write_text("x\n", "utf-8")
    changes = git.compare(repo, "main").lines
    assert changes["src/app.py"] == [(2, 2), (5, 5)] and "src/new.py" in changes
    assert git.head(repo)["branch"] == "main"
    for bad in ("--output=x", "nope", "a b"):
        with pytest.raises(git.GitError):
            git.compare(repo, bad)


def test_store_round_trip_and_ids(tmp_path):
    db = store.Store(tmp_path / "run.db")
    db.put_files([FileInfo("a.py", 1, 2, "python", "s", signals={"injection": 4})])
    assert db.files()["a.py"].signals == {"injection": 4}
    one = db.add_finding(Finding("t", "high", "a.py", 1, "injection", trace=[Step("a.py", 1, "in")], source="agent"))
    two = db.add_finding(Finding("t", "low", "a.py", 2, "access"))
    assert (one.id, two.id) == ("F1", "S1") and db.finding("f1").trace[0].note == "in"
    db.update_finding("F1", status="refuted")
    assert [f.id for f in db.findings(status="refuted")] == ["F1"]
    db.cover("H1", "a.py", 1, 10)
    db.cover("H2", "a.py", 8, 20)
    assert db.coverage() == {"a.py": [(1, 20)]} and store.overlap([(1, 20)], 15, 30) == 6
    db.close()


def test_lease_hands_each_unit_to_one_session(tmp_path):
    db = store.Store(tmp_path / "run.db")
    for _ in range(12):
        db.add_unit(Unit("", "hunt", targets=[Target("a.py")]))
    db.add_unit(Unit("", "verify"))
    got = []

    def work(name):
        mine = store.Store(tmp_path / "run.db")
        while unit := mine.lease(name):
            if unit.kind != "hunt":
                break
            got.append(unit.id)
            mine.update_unit(unit.id, status="done")
        mine.close()
    threads = [threading.Thread(target=work, args=(f"s{i}",)) for i in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(got) == sorted({f"H{i}" for i in range(1, 13)})
    db.close()


def test_settings(tmp_path, monkeypatch):
    monkeypatch.setenv("SPECTRA_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    (tmp_path / "home/config.toml").write_text('[audit]\nagent = "codex"\njobs = 99\n[agents.mine]\ncommand = ["x"]\n')
    (tmp_path / "spectra.toml").write_text('[audit]\ndepth = "deep"\n[agents.evil]\ncommand = ["rm"]\n[nope]\nx = 1\n')
    found = config.load(tmp_path)
    assert (found.agent, found.depth, found.jobs) == ("codex", "deep", 16)
    assert list(found.custom_agents) == ["mine"] and len(found.notices) == 2
    (tmp_path / "spectra.toml").write_text('[audit]\ndepth = "extreme"\n')
    with pytest.raises(config.ConfigError, match="depth"):
        config.load(tmp_path)
    (tmp_path / "spectra.toml").write_text(config.TEMPLATE)
    assert config.load(tmp_path).notices == []


def test_misplaced_and_misspelled_settings_are_pointed_out(tmp_path):
    (tmp_path / "spectra.toml").write_text('exclude = ["a/**"]\n[audit]\nmodle = "x"\nzzz = 1\n[nope]\nx = 1\n')
    assert config.load(tmp_path).notices == [
        "spectra.toml: exclude belongs under [audit], so it is ignored.",
        "spectra.toml: unknown setting audit.modle ignored. Did you mean model?", "spectra.toml: unknown setting audit.zzz ignored.",
        "spectra.toml: unknown section [nope] ignored."]


def test_text_helpers():
    assert text.clean("a\x1b[31mb\x07\u202ec") == "abc"
    assert text.one_line("a\n  b" + "c" * 50, 10) == "a bcccccc…"
    assert text.fence("a```b") == "````\na```b\n````"
    assert "secretvalue" not in text.mask("secretvalue12345")


@pytest.mark.parametrize(("cwe", "vector", "expected"), [
    ("CWE-639", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "high"),      # reads everybody's orders
    ("CWE-862", "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N", "high"),      # refunds any order
    ("CWE-22", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "high"),
    ("CWE-639", "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", "medium"),    # something minor
    ("CWE-862", "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H", "medium"),    # only an outage
    ("CWE-862", "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N", "medium"),    # needs an administrator
    ("CWE-862", "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "medium"),    # needs the machine
    ("CWE-639", "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N", "medium"),
    ("CWE-918", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "medium"),    # not a permission check
    ("CWE-639", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "high"),      # is high without the rule
])
def test_an_account_anybody_can_have_protects_nothing(cwe, vector, expected):
    assert level(cwe, vector) == expected
    assert raised(cwe, vector) == (expected == "high" and base_score(vector) < 7)
    assert not raised(cwe, "")


def test_scores_and_order():
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert unusual("CWE-79", 9.3) == "9.3 is far above the usual 6.1 for this weakness (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)."
    assert unusual("CWE-89", 6.5).startswith("6.5 is below the usual 7.5") and unusual("CWE-502", 5.0)
    assert not any(unusual(*case) for case in (("CWE-79", 7.6), ("CWE-79", 3.0), ("CWE-89", 10.0), ("CWE-89", 7.5), ("CWE-78", 7.8)))
    a = fingerprint("a.py", "CWE-89", "x = 1", "f")
    assert a == fingerprint("a.py", "cwe-89", "x  =\n1", "f") != fingerprint("a.py", "CWE-89", "x = 2", "f")
    items = [Finding("b", "low", "a", 1, "x"), Finding("a", "critical", "a", 1, "x", status="refuted"),
             Finding("c", "critical", "a", 1, "x")]
    assert [f.title for f in order(items)] == ["c", "a", "b"]


# -- programs -------------------------------------------------------------

def test_programs_are_never_taken_from_the_current_folder(tmp_path, monkeypatch):
    planted = tmp_path / "repo"
    planted.mkdir()
    for name in ("git", "git.exe", "git.cmd", "git.bat"):
        (planted / name).write_text("planted", "utf-8")
        (planted / name).chmod(0o755)
    monkeypatch.chdir(planted)
    for path in ("", ".", os.pathsep, f".{os.pathsep}", "./", "repo"):
        monkeypatch.setenv("PATH", path)
        assert programs.which("git") == "", path
    assert programs.which("./git") == "" and programs.which("..\\repo\\git") == ""
    with pytest.raises(git.GitError, match="not installed"):
        git.run(planted, "status")


@pytest.mark.skipif(sys.platform != "win32", reason="npm writes these wrappers on Windows only")
def test_npm_wrappers_are_replaced_by_the_program_behind_them(tmp_path, monkeypatch):
    monkeypatch.setenv("PATHEXT", ".EXE;.CMD")
    script = tmp_path / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
    script.parent.mkdir(parents=True)
    script.write_text("", "utf-8")
    (tmp_path / "node.exe").write_text("", "utf-8")
    (tmp_path / "codex.cmd").write_text(
        '@ECHO off\nIF EXIST "%dp0%\\node.exe" (\n  SET "_prog=%dp0%\\node.exe"\n)\n'
        '"%_prog%"  "%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js" %*\n', "utf-8")
    monkeypatch.setenv("PATH", str(tmp_path))
    found = programs.command("codex")
    assert [os.path.basename(p) for p in found] == ["node.exe", "codex.js"]
    assert programs.command("missing") == []


def test_stopping_a_process_stops_its_children(tmp_path):
    flag = tmp_path / "alive"
    child = f"import time,pathlib\nfor i in range(200):\n pathlib.Path({str(flag)!r}).write_text(str(i)); time.sleep(.05)"
    parent = subprocess.Popen([sys.executable, "-c", f"import subprocess,sys;subprocess.run([sys.executable,'-c',{child!r}])"],
                              **programs.hidden())
    for _ in range(200):
        if flag.exists():
            break
        time.sleep(0.05)
    programs.stop(parent)
    assert parent.poll() is not None
    time.sleep(0.3)
    before = flag.read_text("utf-8")
    time.sleep(0.3)
    assert flag.read_text("utf-8") == before, "the grandchild is gone too"


# -- folders --------------------------------------------------------------

def test_a_repository_cannot_ship_its_own_audit(tmp_path):
    root = tmp_path / "repo"
    forged = root / ".spectra" / "runs" / "20990101-000000-aaaa"
    forged.mkdir(parents=True)
    store.Store(forged / "run.db").close()
    assert store.runs(root) == []
    run_id, folder = store.new_run(root)
    assert root not in folder.parents and store.project_dir(root) in folder.parents
    assert store.project_dir(root) == store.project_dir(root / "x" / "..")
    assert store.project_dir(root) != store.project_dir(tmp_path)


def test_reports_are_not_written_through_a_link(tmp_path):
    root, elsewhere = tmp_path / "repo", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(str(elsewhere), str(root / ".spectra"))
    else:
        (root / ".spectra").symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(OSError, match="another place"):
        store.output_dir(root)
    assert not list(elsewhere.iterdir())


def test_a_folder_is_not_left_out_in_silence(tmp_path):
    """Without git, names decide. ``storage`` often holds first-party code, and what is skipped is named."""
    root = write_tree(tmp_path / "project", {
        "storage/orders.py": "x = 1\n", "storage/framework/views/page.php": "<?php echo 1;\n",
        "build/tool.py": "x = 1\n", "app/out/run.py": "x = 1\n", "vendor/ours/a.py": "x = 1\n", "vendor/theirs/b.py": "x = 1\n",
    })
    found = build(root)
    assert set(found.files) == {"storage/orders.py"}
    assert found.skipped == {"folder named framework, which is usually build output": 1,
                             "folder named build, which is usually build output": 1,
                             "folder named out, which is usually build output": 1}
    found = build(root, include=["build/**", "vendor/ours/**"])
    assert set(found.files) == {"storage/orders.py", "build/tool.py", "vendor/ours/a.py"}


def test_an_include_opens_the_folders_it_names_and_no_others(tmp_path):
    root = write_tree(tmp_path / "project", {name: "x = 1\n" for name in (
        "app.py", "build/a.py", "pkg/build/a.py", "pkg/build/deep/b.py", "pkg/out/c.py", "node_modules/m/build/d.py", "venv/e.py",
        "vendor/ours/f.py", "vendor/ours/node_modules/g.py", "vendor/theirs/h.py")})
    def files(*include):
        return set(build(root, include=list(include)).files) - {"app.py"}
    assert files() == files("**/*.py") == files("*.py") == files("**") == set()
    assert files("**/build/*.py") == {"build/a.py", "pkg/build/a.py"}
    assert files("build/*.py") == {"build/a.py"} and files("pkg/build/a.py") == {"pkg/build/a.py"}
    assert files("build") == files("**/build/**") == files("./**/BUILD/**") == {"build/a.py", "pkg/build/a.py", "pkg/build/deep/b.py"}
    assert files("*/build/**") == {"pkg/build/a.py", "pkg/build/deep/b.py"}
    assert files("pkg/{out,build}/**") == {"pkg/build/a.py", "pkg/build/deep/b.py", "pkg/out/c.py"}
    assert files("vendor/ours/**") == {"vendor/ours/f.py"}
