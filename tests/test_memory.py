"""Resource limits must not truncate the audit or split a cross-file trace."""

import sys
from concurrent.futures import Future
from unittest.mock import Mock, patch

import pytest

from spectra_audit.audit.run import Audit
from spectra_audit.cli.board import Board
from spectra_audit.core import git, inventory, memory
from spectra_audit.engine import flow, scan
from spectra_audit.engine.syntax import Syntax
from spectra_audit.server import desk


@pytest.mark.parametrize(("free", "expected"), [(None, 1), (3 * memory.GIB - 1, 1), (3 * memory.GIB, 2), (8 * memory.GIB, 4)])
def test_parallelism(monkeypatch, free, expected):
    monkeypatch.setattr(memory, "available", lambda: free)
    assert Audit(Mock(), Mock(), jobs=4).jobs == expected
    assert memory.parallelism(1) == 1


def test_low_memory_scan_is_serial_and_audit_explains_limit(monkeypatch):
    monkeypatch.setattr(memory, "available", lambda: memory.GIB)
    monkeypatch.setattr(scan, "ProcessPoolExecutor", Mock(side_effect=AssertionError))
    monkeypatch.setattr(scan, "_scan_chunk", lambda root, chunk: chunk)
    assert list(scan._run_chunks(".", [[1], [2]], 50_000_000)) == [(0, [1]), (1, [2])]
    audit = Audit(Mock(), Mock(), jobs=4)
    look = Mock(live=False)
    with patch.object(audit, "conduct", return_value=None), patch.object(Board, "_lines"):
        Board(look, audit, "sample", "fake").follow()
    assert "1 concurrent session" in look.note.call_args.args[0]


def test_stream_results_and_retry_only_unfinished(monkeypatch):
    monkeypatch.setattr(memory, "available", lambda: 4 * memory.GIB)
    monkeypatch.setattr(scan.os, "cpu_count", lambda: 2)
    monkeypatch.setattr(scan, "_scan_chunk", lambda root, chunk: chunk)
    slow, fast, broken = Future(), Future(), Future()
    fast.set_result([2])
    broken.set_exception(RuntimeError("worker stopped"))
    with patch.object(scan, "ProcessPoolExecutor") as executor:
        pool = executor.return_value.__enter__.return_value
        pool.submit.side_effect = [slow, fast, broken]
        results = scan._run_chunks(".", [[1], [2], [3]], 50_000_000)
        assert next(results) == (1, [2])
        assert pool.submit.call_count == 2
        assert list(results) == [(0, [1]), (2, [3])]


def test_inventory_budget_counts_decoded_strings_and_evicts_oldest(tmp_path, monkeypatch):
    text = "🦆" * 20
    monkeypatch.setattr(inventory, "TEXT_CACHE_BYTES", 2 * sys.getsizeof(text))
    for path in "abc":
        (tmp_path / path).write_text(text, encoding="utf-8")
    inv = inventory.Inventory(tmp_path)
    for path in "abac":
        assert inv.text(path) == text
    assert list(inv._text) == ["a", "c"]
    assert inv._bytes <= inventory.TEXT_CACHE_BYTES
    inv.forget()
    assert not inv._text and inv._bytes == 0
    (tmp_path / "big").write_text(text * 5, encoding="utf-8")
    assert inv.text("big") == text * 5 and not inv._text


def test_desk_budget_includes_line_objects_and_skips_oversize(monkeypatch):
    cache = desk._Lines()
    rows = ["hello"]
    monkeypatch.setattr(desk, "CACHE_BYTES", 2 * (sys.getsizeof(rows) + sys.getsizeof(rows[0])))
    cache.put("a", rows)
    cache.put("b", rows)
    assert cache.get("a") == rows
    cache.put("c", rows)
    assert cache.get("b") is None
    assert cache.put("huge", rows * 100) == rows * 100
    assert cache.get("huge") is None
    assert cache.get("a") == cache.get("c") == rows
    assert cache._size <= desk.CACHE_BYTES


def test_old_files_share_one_total_budget_across_batches(tmp_path, monkeypatch):
    monkeypatch.setattr(git, "BLOB_BATCH_BYTES", 4)
    header = b"a" * 40 + b" blob 3\n"
    with patch.object(git, "_cat_file", side_effect=[header * 3, header + b"abc\n", header + b"def\n"]) as cat:
        assert list(git.old_texts(tmp_path, "base", ["a", "b", "c"], 4, budget=7)) == [("a", "abc"), ("b", "def")]
    assert [len(call.args[2]) for call in cat.call_args_list] == [3, 1, 1]


def test_tracker_releases_nodes_but_follows_forward_calls():
    tracker = flow.Tracker([
        Syntax("a.py", "python", '@app.get("/orders")\ndef view(status: str):\n    return service.search_orders(status)\n'),
        Syntax("other.py", "python", "def unrelated():\n    return 1\n"),
        Syntax("service.py", "python", 'def search_orders(status):\n    return conn.execute("SELECT " + status)\n'),
    ])
    assert all(fn.node is None for fn in tracker.functions)
    assert {file for hit in tracker.run() for file, _, _ in hit.taint.steps} == {"a.py", "service.py"}
    assert all(fn.node is None for fn in tracker.functions)


def test_walk_drops_expression_values():
    syntax = Syntax("value.py", "python", "x = 3 + 4\n" * 300)
    tracker = flow.Tracker([syntax])
    fn = tracker.functions[0]
    fn.node = syntax.root
    walker = flow._Walker(tracker, 0, fn, syntax)
    walker.run()
    assert not walker.values
