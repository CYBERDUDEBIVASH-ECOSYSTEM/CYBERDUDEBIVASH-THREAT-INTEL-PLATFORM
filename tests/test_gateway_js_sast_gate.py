"""Offline negative controls for fail-closed Gateway JavaScript SAST."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import ci_gateway_js_sast as gate

HEAD = "a" * 40
BASE = "b" * 40


def fixture(tmp_path, monkeypatch):
    source = tmp_path / "workers" / "intel-gateway" / "src"
    source.mkdir(parents=True)
    (source / "handler.js").write_text("export const answer = 42;\n", encoding="utf-8")
    manifest = tmp_path / "scope.json"
    manifest.write_text(json.dumps({
        "event": "pull_request", "base_sha": BASE, "head_sha": HEAD,
        "target_count": 1, "targets": ["workers/intel-gateway/src/handler.js"],
    }), encoding="utf-8")
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    return source, manifest


@pytest.mark.parametrize("name", [
    "../outside.js",
    "scripts/a.js",
    "/absolute/a.js",
    "workers/intel-gateway/src/../../outside.js",
    "workers/intel-gateway/src/handler.js\\outside",
])
def test_reject_untrusted_source_paths(tmp_path, name):
    (tmp_path / "workers" / "intel-gateway" / "src").mkdir(parents=True)
    with pytest.raises(ValueError):
        gate.source_targets(tmp_path, [name])


def test_source_paths_only_include_exact_js_files(tmp_path, monkeypatch):
    source, _ = fixture(tmp_path, monkeypatch)
    (source / "new.txt").write_text("ignored")
    selected = gate.source_targets(tmp_path, [
        "workers/intel-gateway/src/new.txt",
        "workers/intel-gateway/src/deleted.js",
        "workers/intel-gateway/src/handler.js",
        "workers/intel-gateway/src/handler.js",
    ])
    assert selected == ["workers/intel-gateway/src/handler.js"]


def test_symlink_escape_is_rejected(tmp_path, monkeypatch):
    source, _ = fixture(tmp_path, monkeypatch)
    other = tmp_path / "secret.js"
    other.write_text("export const notOwned = true")
    try:
        (source / "alias.js").symlink_to(other)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError, match="SYMLINK"):
        gate.source_targets(tmp_path, ["workers/intel-gateway/src/alias.js"])


def test_exact_head_checkout_required(tmp_path, monkeypatch):
    fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(gate.subprocess, "run", lambda *a, **kw: SimpleNamespace(stdout=BASE + "\n"))
    with pytest.raises(ValueError, match="HEAD_MISMATCH"):
        gate.verify_checkout(tmp_path, HEAD)


def test_diff_selection_is_bounded_and_does_not_execute_changed_code(tmp_path, monkeypatch):
    fixture(tmp_path, monkeypatch)
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args[:3])
        if args[:2] == ["git", "diff"]:
            return SimpleNamespace(stdout=b"workers/intel-gateway/src/handler.js\0")
        if args[:2] == ["git", "fetch"]:
            return SimpleNamespace(stdout=b"")
        raise AssertionError(args)

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    assert gate.select_targets(tmp_path, "pull_request", BASE, HEAD) == [
        "workers/intel-gateway/src/handler.js"
    ]
    assert [x[1] for x in calls] == ["fetch", "diff"]


def test_missing_pr_diff_fails_closed(tmp_path):
    with pytest.raises(ValueError, match="MISSING_DIFF_AUTHORITY"):
        gate.select_targets(tmp_path, "pull_request", "", HEAD)


def test_report_rejects_missing_coverage_and_errors():
    target = ["workers/intel-gateway/src/handler.js"]
    doc = {"version": "1.148.0", "results": [], "errors": [],
           "paths": {"scanned": target}}
    assert gate.validate_report(doc, target) == []
    with pytest.raises(ValueError, match="INCOMPLETE_SCAN"):
        gate.validate_report({**doc, "paths": {"scanned": []}}, target)
    with pytest.raises(RuntimeError, match="REPORTED_ERRORS"):
        gate.validate_report({**doc, "errors": [{"type": "ParseError"}]}, target)
    with pytest.raises(ValueError, match="REPORT_INVALID"):
        gate.validate_report({"results": [], "errors": []}, target)


def test_scanner_errors_are_reported_as_kind_level_and_path_only(capsys):
    target = "workers/intel-gateway/src/__tests__/a.test.js"
    secret = "AKIAIOSFODNN7EXAMPLE"
    err = {"code": "3", "level": "warn", "path": target, "message": f"Syntax error near {secret}",
           "type": ["PartialParsing", [{"path": target, "start": {"line": 81}}]]}
    doc = {"version": "1.148.0", "results": [], "errors": [err, "junk", {"type": "x" * 500, "path": "../../etc/passwd"}],
           "paths": {"scanned": [target]}}
    with pytest.raises(RuntimeError, match="REPORTED_ERRORS"):
        gate.validate_report(doc, [target])
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert lines[0] == {"scanner": "semgrep", "error": "PartialParsing", "level": "warn", "path": target}
    assert lines[1]["error"] == "UNKNOWN" and lines[1]["path"] == "UNKNOWN_TARGET"
    assert len(lines[2]["error"]) <= 40 and lines[2]["path"] == "UNKNOWN_TARGET"
    assert secret not in json.dumps(lines)


def test_main_names_its_own_reason_code_but_never_other_exception_text(tmp_path, monkeypatch, capsys):
    scope = tmp_path / "scope.json"
    monkeypatch.setattr(gate.sys, "argv", ["gate", "--scan-from", str(scope)])
    scope.write_text("{not json", encoding="utf-8")
    assert gate.main() == 1
    err = capsys.readouterr().err
    assert "fail-closed: JSONDecodeError" in err and "Expecting" not in err

    def boom(*_a, **_k):
        raise RuntimeError("JS_SAST_REPORT_MISSING")
    monkeypatch.setattr(gate, "scan", boom)
    assert gate.main() == 1
    assert "fail-closed: RuntimeError JS_SAST_REPORT_MISSING" in capsys.readouterr().err

    def leak(*_a, **_k):
        raise RuntimeError("token ghp_secret in /home/runner/work")
    monkeypatch.setattr(gate, "scan", leak)
    assert gate.main() == 1
    err = capsys.readouterr().err
    assert err.strip().endswith("fail-closed: RuntimeError") and "ghp_" not in err


@pytest.mark.parametrize(("case", "returncode", "expect"), [
    ("clean", 0, None),
    ("finding", 1, "JS_SAST_SCANNER_FAILED_OR_FINDINGS"),
    ("finding_but_zero_exit", 0, "JS_SAST_SECURITY_FINDINGS"),
    ("scanner_error", 2, "JS_SAST_SCANNER_FAILED_OR_FINDINGS"),
    ("missing_report", 1, "JS_SAST_REPORT_MISSING"),
    ("missing_coverage", 0, "JS_SAST_INCOMPLETE_SCAN"),
    ("malformed_report", 0, "Expecting property name"),
])
def test_scan_fails_closed_on_findings_errors_and_missing_evidence(
    tmp_path, monkeypatch, case, returncode, expect
):
    source, manifest = fixture(tmp_path, monkeypatch)
    target = "workers/intel-gateway/src/handler.js"

    def fake_run(args, **kwargs):
        if args[:3] == ["git", "rev-parse", "HEAD"]:
            return SimpleNamespace(stdout=HEAD + "\n", returncode=0)
        assert args[0] == "semgrep"
        assert "--error" in args and "--severity" in args
        assert target in args
        report = tmp_path / gate.REPORT
        if case == "missing_report":
            return SimpleNamespace(returncode=returncode)
        if case == "malformed_report":
            report.write_text("{invalid}", encoding="utf-8")
        else:
            report.write_text(json.dumps({
                "version": "1.148.0",
                "results": ([{"path": target, "check_id": "security.synthetic",
                             "start": {"line": 1}}]
                            if case.startswith("finding") else []),
                "errors": [],
                "paths": {"scanned": [] if case == "missing_coverage" else [target]},
            }), encoding="utf-8")
        return SimpleNamespace(returncode=returncode)

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    if expect:
        with pytest.raises((RuntimeError, ValueError, json.JSONDecodeError), match=expect):
            gate.scan(tmp_path, manifest)
    else:
        assert gate.scan(tmp_path, manifest) == 0


def test_empty_verified_scope_skips_external_scanner(tmp_path, monkeypatch):
    _, manifest = fixture(tmp_path, monkeypatch)
    manifest.write_text(json.dumps({
        "event": "pull_request", "base_sha": BASE, "head_sha": HEAD,
        "target_count": 0, "targets": [],
    }), encoding="utf-8")

    def fake_run(args, **kwargs):
        assert args[:3] == ["git", "rev-parse", "HEAD"]
        return SimpleNamespace(stdout=HEAD + "\n")

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    assert gate.scan(tmp_path, manifest) == 0
