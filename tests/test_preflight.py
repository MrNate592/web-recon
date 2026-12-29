import webrecon.config as config_module
import webrecon.preflight as preflight


def test_check_tool_reports_missing_when_not_on_path(monkeypatch):
    monkeypatch.setattr(preflight.shutil, "which", lambda name: None)
    spec = preflight.ToolSpec("subfinder", "subfinder", "asset discovery", None)

    result = preflight._check_tool(spec)

    assert result.found is False
    assert result.signature_ok is None
    assert result.path is None


def test_check_tool_skips_signature_check_when_spec_has_no_markers(monkeypatch):
    monkeypatch.setattr(preflight.shutil, "which", lambda name: "/usr/bin/subfinder")

    def _fail(*a, **k):
        raise AssertionError("no signature check should run for a tool with no markers")

    monkeypatch.setattr(preflight, "verify_tool_signature", _fail)
    spec = preflight.ToolSpec("subfinder", "subfinder", "asset discovery", None)

    result = preflight._check_tool(spec)

    assert result.found is True
    assert result.signature_ok is None
    assert result.path == "/usr/bin/subfinder"


def test_check_tool_reports_bad_signature(monkeypatch):
    monkeypatch.setattr(preflight.shutil, "which", lambda name: "/usr/bin/httpx")
    monkeypatch.setattr(preflight, "verify_tool_signature", lambda *a, **k: False)
    spec = preflight.ToolSpec("httpx", "httpx", "service fingerprinting", ("projectdiscovery",))

    result = preflight._check_tool(spec)

    assert result.found is True
    assert result.signature_ok is False
    assert result.path == "/usr/bin/httpx"


def test_check_required_tools_returns_one_result_per_tool(monkeypatch):
    monkeypatch.setattr(preflight.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(preflight, "verify_tool_signature", lambda *a, **k: True)

    results = preflight.check_required_tools(config_module.Config())

    assert len(results) == 8
    assert all(r.found for r in results)
    labels = {r.spec.label for r in results}
    assert labels == {"subfinder", "httpx", "naabu", "katana", "ffuf", "gau", "uncover", "vulnx"}


def test_run_preflight_check_is_a_noop_under_dry_run(monkeypatch):
    def _fail(*a, **k):
        raise AssertionError("dry-run should never touch PATH at all")

    monkeypatch.setattr(preflight.shutil, "which", _fail)

    results = preflight.run_preflight_check(config_module.Config(dry_run=True))

    assert results == []


def test_run_preflight_check_reports_and_returns_results_when_not_dry_run(monkeypatch):
    monkeypatch.setattr(preflight.shutil, "which", lambda name: None)
    monkeypatch.setattr(preflight, "verify_tool_signature", lambda *a, **k: True)

    results = preflight.run_preflight_check(config_module.Config(dry_run=False))

    assert len(results) == 8
    assert all(not r.found for r in results)
