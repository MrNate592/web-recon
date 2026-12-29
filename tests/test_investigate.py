import json
from types import SimpleNamespace

import webrecon.config as config_module
import webrecon.investigate as investigate
import webrecon.investigate_cli as investigate_cli
from webrecon.models import InvestigationVerdict, Lead, Priority, ReconResult, RequestLogEntry
from webrecon.scope import Scope


def _lead(id_="lead-x", priority="low"):
    return Lead(id=id_, target="https://api.example.com/", hypothesis="h", priority=priority)


class _FakeMessages:
    """Stands in for anthropic.Anthropic().messages -- returns the next
    canned response each call, no real network/API call made."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def create(self, **kwargs):
        self.calls += 1
        return self._responses[self.calls - 1]


class _FakeClient:
    def __init__(self, responses):
        self.messages = _FakeMessages(responses)


def _install_fake_anthropic(monkeypatch, responses):
    import anthropic

    client = _FakeClient(responses)
    monkeypatch.setattr(anthropic, "Anthropic", lambda: client)
    return client


def _tool_use(name, input_, id_="t1"):
    return SimpleNamespace(type="tool_use", name=name, input=input_, id=id_)


def _response(blocks):
    return SimpleNamespace(content=blocks)


def test_execute_http_request_rejects_out_of_scope_url_without_network(monkeypatch):
    def _fail(*a, **k):
        raise AssertionError("no request should be sent for an out-of-scope URL")

    monkeypatch.setattr(investigate._OPENER, "open", _fail)
    scope = Scope(domains=["*.example.com"])
    from webrecon.backoff import BlockTracker

    observation, block_reason, log_entry = investigate._execute_http_request(
        {"method": "GET", "url": "https://evil.org/"}, scope, BlockTracker()
    )

    assert block_reason is None
    assert log_entry.status is None
    assert "out of scope" in log_entry.note
    assert observation.startswith("ERROR")


def test_request_cap_stops_the_loop(monkeypatch):
    cfg = config_module.Config(
        investigate_max_requests_per_lead=2,
        investigate_max_turns_per_lead=50,
        investigate_timeout_per_lead_sec=600,
    )
    monkeypatch.setattr(investigate, "CONFIG", cfg)

    http_call = _tool_use("http_request", {"method": "GET", "url": "https://api.example.com/x"})
    client = _install_fake_anthropic(monkeypatch, [_response([http_call])] * 3)

    counter = {"n": 0}

    def _fake_execute(tool_input, scope, tracker):
        counter["n"] += 1
        return (
            "status=200\nok",
            None,
            RequestLogEntry(method="GET", url=tool_input["url"], status=200, note="ok"),
        )

    monkeypatch.setattr(investigate, "_execute_http_request", _fake_execute)

    result = investigate._investigate_lead_live(_lead(), Scope(domains=["*.example.com"]), [])

    assert result.stopped_reason == "request_cap"
    assert result.verdict == InvestigationVerdict.needs_manual_review
    assert counter["n"] == 2
    assert client.messages.calls == 3


def test_turn_cap_stops_the_loop_when_model_never_calls_a_tool(monkeypatch):
    cfg = config_module.Config(investigate_max_turns_per_lead=2)
    monkeypatch.setattr(investigate, "CONFIG", cfg)

    text_only = _response([SimpleNamespace(type="text", text="thinking...")])
    client = _install_fake_anthropic(monkeypatch, [text_only, text_only])

    result = investigate._investigate_lead_live(_lead(), Scope(domains=["*.example.com"]), [])

    assert result.stopped_reason == "turn_cap"
    assert client.messages.calls == 2


def test_time_cap_stops_before_any_model_call(monkeypatch):
    cfg = config_module.Config(investigate_timeout_per_lead_sec=10, investigate_max_turns_per_lead=50)
    monkeypatch.setattr(investigate, "CONFIG", cfg)

    times = iter([100.0, 111.0])
    monkeypatch.setattr(investigate.time, "monotonic", lambda: next(times))

    class _FailingMessages:
        def create(self, **kwargs):
            raise AssertionError("the model should never be called once the time cap has tripped")

    class _FailingClient:
        def __init__(self):
            self.messages = _FailingMessages()

    import anthropic

    monkeypatch.setattr(anthropic, "Anthropic", _FailingClient)

    result = investigate._investigate_lead_live(_lead(), Scope(domains=["*.example.com"]), [])

    assert result.stopped_reason == "time_cap"


def test_detected_block_ends_loop_after_exactly_one_model_call(monkeypatch):
    cfg = config_module.Config(
        investigate_max_turns_per_lead=50,
        investigate_max_requests_per_lead=50,
        investigate_timeout_per_lead_sec=600,
    )
    monkeypatch.setattr(investigate, "CONFIG", cfg)

    http_call = _tool_use("http_request", {"method": "GET", "url": "https://api.example.com/x"})
    client = _install_fake_anthropic(monkeypatch, [_response([http_call])])

    def _fake_execute(tool_input, scope, tracker):
        return (
            "status=429\nBLOCK DETECTED",
            "rate_limited_429",
            RequestLogEntry(method="GET", url=tool_input["url"], status=429, note="blocked"),
        )

    monkeypatch.setattr(investigate, "_execute_http_request", _fake_execute)

    result = investigate._investigate_lead_live(_lead(), Scope(domains=["*.example.com"]), [])

    assert client.messages.calls == 1
    assert result.stopped_reason == "block_detected"
    assert result.verdict == InvestigationVerdict.needs_manual_review


def test_test_injection_request_cap_already_exhausted_stops_without_calling_probe(monkeypatch):
    cfg = config_module.Config(investigate_max_requests_per_lead=0, investigate_max_turns_per_lead=50)
    monkeypatch.setattr(investigate, "CONFIG", cfg)

    injection_call = _tool_use("test_injection", {"url": "https://api.example.com/x", "method": "GET", "param": "id"})
    _install_fake_anthropic(monkeypatch, [_response([injection_call])])

    def _fail(*a, **k):
        raise AssertionError("run_injection_probe should not be called when the budget is already exhausted")

    monkeypatch.setattr(investigate, "run_injection_probe", _fail)

    result = investigate._investigate_lead_live(_lead(), Scope(domains=["*.example.com"]), [])

    assert result.stopped_reason == "request_cap"
    assert result.verdict == InvestigationVerdict.needs_manual_review


def test_test_injection_success_accumulates_logs_and_continues_loop(monkeypatch):
    cfg = config_module.Config(
        investigate_max_requests_per_lead=20, investigate_max_turns_per_lead=50, investigate_timeout_per_lead_sec=600
    )
    monkeypatch.setattr(investigate, "CONFIG", cfg)

    injection_call = _tool_use("test_injection", {"url": "https://api.example.com/x", "method": "GET", "param": "id"})
    verdict_call = _tool_use("submit_verdict", {"verdict": "not_confirmed", "summary": "clean", "evidence": []})
    client = _install_fake_anthropic(monkeypatch, [_response([injection_call]), _response([verdict_call])])

    sub_logs = [
        RequestLogEntry(method="GET", url="https://api.example.com/x?id=1", status=200, note="baseline"),
        RequestLogEntry(method="GET", url="https://api.example.com/x?id=<wr>", status=200, note="xss"),
    ]

    def _fake_probe(url, method, param, scope, tracker, *, body, timeout, remaining_requests):
        assert remaining_requests == 20
        return "baseline: status=200\nxss_probe: no reflection detected", None, sub_logs

    monkeypatch.setattr(investigate, "run_injection_probe", _fake_probe)

    result = investigate._investigate_lead_live(_lead(), Scope(domains=["*.example.com"]), [])

    assert client.messages.calls == 2
    assert result.stopped_reason == "submit_verdict"
    assert result.requests_made == sub_logs


def test_test_injection_block_detected_ends_loop(monkeypatch):
    cfg = config_module.Config(
        investigate_max_requests_per_lead=20, investigate_max_turns_per_lead=50, investigate_timeout_per_lead_sec=600
    )
    monkeypatch.setattr(investigate, "CONFIG", cfg)

    injection_call = _tool_use("test_injection", {"url": "https://api.example.com/x", "method": "GET", "param": "id"})
    client = _install_fake_anthropic(monkeypatch, [_response([injection_call])])

    sub_logs = [RequestLogEntry(method="GET", url="https://api.example.com/x?id=1", status=429, note="blocked: rate_limited_429")]

    def _fake_probe(url, method, param, scope, tracker, *, body, timeout, remaining_requests):
        return "status=429\nBLOCK DETECTED", "rate_limited_429", sub_logs

    monkeypatch.setattr(investigate, "run_injection_probe", _fake_probe)

    result = investigate._investigate_lead_live(_lead(), Scope(domains=["*.example.com"]), [])

    assert client.messages.calls == 1
    assert result.stopped_reason == "block_detected"
    assert result.verdict == InvestigationVerdict.needs_manual_review
    assert result.requests_made == sub_logs


def test_submit_verdict_ends_loop_cleanly(monkeypatch):
    monkeypatch.setattr(investigate, "CONFIG", config_module.Config())
    verdict_call = _tool_use(
        "submit_verdict",
        {"verdict": "confirmed", "summary": "it's real", "evidence": ["GET /x -> 200"]},
    )
    _install_fake_anthropic(monkeypatch, [_response([verdict_call])])

    result = investigate._investigate_lead_live(_lead(), Scope(domains=["*.example.com"]), [])

    assert result.stopped_reason == "submit_verdict"
    assert result.verdict == InvestigationVerdict.confirmed
    assert result.summary == "it's real"
    assert result.evidence == ["GET /x -> 200"]


def test_dry_run_produces_valid_report_without_touching_anthropic(monkeypatch):
    monkeypatch.setattr(investigate, "CONFIG", config_module.Config(dry_run=True))

    import anthropic

    def _fail(*a, **k):
        raise AssertionError("anthropic.Anthropic should never be constructed in dry-run")

    monkeypatch.setattr(anthropic, "Anthropic", _fail)

    recon = ReconResult(
        scope_domains=["*.example.com"],
        leads=[
            Lead(id="lead-001", target="https://api.example.com/v1/users", hypothesis="h1", priority="high"),
            Lead(id="lead-002", target="https://admin.example.com/admin/reset-all", hypothesis="h2", priority="critical"),
        ],
    )
    scope = Scope(domains=["*.example.com"])

    report = investigate.run_investigation(recon, scope)

    verdicts = {inv.lead_id: inv.verdict for inv in report.investigations}
    assert verdicts["lead-001"] == InvestigationVerdict.confirmed
    assert verdicts["lead-002"] == InvestigationVerdict.needs_manual_review
    assert not report.meta.errors


def test_claude_code_backend_raises_for_dry_run_and_live(monkeypatch):
    for dry in (True, False):
        cfg = config_module.Config(llm_backend="claude_code", dry_run=dry)
        monkeypatch.setattr(investigate, "CONFIG", cfg)
        recon = ReconResult(scope_domains=["*.example.com"], leads=[])
        scope = Scope(domains=["*.example.com"])
        try:
            investigate.run_investigation(recon, scope)
            assert False, "expected RuntimeError"
        except RuntimeError as exc:
            assert "claude_code" in str(exc)


def test_cli_refuses_without_confirm_flag(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(
        investigate_cli, "run_investigation", lambda *a, **k: called.append(True)
    )

    input_path = tmp_path / "result.json"
    input_path.write_text("{}", encoding="utf-8")
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(json.dumps({"domains": ["example.com"]}), encoding="utf-8")

    rc = investigate_cli.main(["--input", str(input_path), "--scope", str(scope_path)])

    assert rc == 1
    assert not called


def test_filter_leads_lead_id_and_priority_combine_with_and_semantics():
    leads = [
        Lead(id="a", target="t", hypothesis="h", priority="low"),
        Lead(id="b", target="t", hypothesis="h", priority="high"),
        Lead(id="c", target="t", hypothesis="h", priority="critical"),
    ]

    assert {l.id for l in investigate._filter_leads(leads, ["a", "c"], None)} == {"a", "c"}
    assert {l.id for l in investigate._filter_leads(leads, None, Priority.high)} == {"b", "c"}
    assert {l.id for l in investigate._filter_leads(leads, ["a", "b", "c"], Priority.high)} == {"b", "c"}
