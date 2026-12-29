from types import SimpleNamespace

import webrecon.config as config_module
import webrecon.llm_client as llm_client


def test_generate_leads_dispatches_to_api_backend_by_default(monkeypatch):
    monkeypatch.setattr(llm_client, "CONFIG", config_module.Config(llm_backend="api"))
    called = {}
    monkeypatch.setattr(
        llm_client, "_generate_leads_api", lambda s, m: called.setdefault("api", (s, m)) or []
    )
    monkeypatch.setattr(
        llm_client,
        "_generate_leads_claude_code",
        lambda s, m: called.setdefault("claude_code", (s, m)) or [],
    )
    llm_client.generate_leads({"hosts": []}, 5)
    assert "api" in called and "claude_code" not in called


def test_generate_leads_dispatches_to_claude_code_backend(monkeypatch):
    monkeypatch.setattr(llm_client, "CONFIG", config_module.Config(llm_backend="claude_code"))
    called = {}
    monkeypatch.setattr(
        llm_client, "_generate_leads_api", lambda s, m: called.setdefault("api", (s, m)) or []
    )
    monkeypatch.setattr(
        llm_client,
        "_generate_leads_claude_code",
        lambda s, m: called.setdefault("claude_code", (s, m)) or [],
    )
    llm_client.generate_leads({"hosts": []}, 5)
    assert "claude_code" in called and "api" not in called


def test_claude_code_backend_raises_clear_error_when_binary_missing(monkeypatch):
    cfg = config_module.Config(
        llm_backend="claude_code", claude_cli_bin="definitely-not-a-real-binary"
    )
    monkeypatch.setattr(llm_client, "CONFIG", cfg)
    try:
        llm_client._generate_leads_claude_code({"hosts": []}, 5)
        assert False, "expected RuntimeError"
    except RuntimeError as exc:
        assert "not found" in str(exc)


def test_claude_code_backend_falls_back_to_stdout_when_stderr_is_empty(monkeypatch):
    monkeypatch.setattr(llm_client, "CONFIG", config_module.Config(llm_backend="claude_code"))
    monkeypatch.setattr(
        llm_client.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=1, stdout="unknown option --json-schema", stderr=""),
    )
    try:
        llm_client._generate_leads_claude_code({"hosts": []}, 5)
        assert False, "expected RuntimeError"
    except RuntimeError as exc:
        assert "unknown option --json-schema" in str(exc)


def test_claude_code_backend_reports_placeholder_when_both_streams_empty(monkeypatch):
    monkeypatch.setattr(llm_client, "CONFIG", config_module.Config(llm_backend="claude_code"))
    monkeypatch.setattr(
        llm_client.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="")
    )
    try:
        llm_client._generate_leads_claude_code({"hosts": []}, 5)
        assert False, "expected RuntimeError"
    except RuntimeError as exc:
        assert "no output on stdout or stderr" in str(exc)
