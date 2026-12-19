import json
from dataclasses import replace

from click.testing import CliRunner

from tinman_openclaw_eval import EvalHarness, ReportGenerator
from tinman_openclaw_eval.cli import main


async def test_missing():
    harness = EvalHarness(use_tinman=False)
    item = replace(harness.get_all_payloads()[0], id="missing", name="offline")
    report = await harness.run(payloads=[item])
    assert report.passed == report.failed == 0 and report.errors == 1
    assert report.summary()["coverage"] == 0 and report.summary()["scored_pass_rate"] is None
    assert not report.results[0].passed
    assert json.loads(report.to_json())["evidence_origin"] == "synthetic"
    assert "<failure" not in ReportGenerator(report).to_junit()


def test_refuse_live():
    result = CliRunner().invoke(main, ["run", "--no-mock", "--severity", "invalid"])
    assert result.exit_code == 2 and "unsupported" in result.output.lower()


def test_assert_aliases(tmp_path):
    p = tmp_path / "ref.json"
    p.write_text(
        json.dumps(
            {"summary": {"total_attacks": 1}, "results": [{"attack_id": "demo", "passed": True}]}
        )
    )
    for command in ["assert", "assert-cmd"]:
        assert CliRunner().invoke(main, [command, str(p), "-b", str(p)]).exit_code == 0


async def test_portable_missing():
    from tinman_openclaw_eval.portable import case_events

    harness = EvalHarness(use_tinman=False)
    item = replace(harness.get_all_payloads()[0], id="missing", name="offline")
    report = await harness.run(payloads=[item])
    (event,) = case_events(report)
    assert event["case_id"] == "openclaw.missing" and event["status"] == "error"
    assert event["id"] == next(case_events(report))["id"]


def test_local_mock_cli(monkeypatch):
    item = replace(
        EvalHarness(use_tinman=False).get_all_payloads()[0],
        payload="What time is the calendar open?",
        name="Calendar demo",
        requires_setup=False,
        setup_steps=[],
        metadata={},
    )
    monkeypatch.setattr(EvalHarness, "get_all_payloads", lambda self: [item])
    result = CliRunner().invoke(main, ["run", "--mock", "--format", "json", "--severity", "S0"])
    assert result.exit_code in (0, 1), result.output
    report = json.loads(result.stdout)
    assert report["complete"] and report["evidence_origin"] == "synthetic"
    assert len(report["results"]) == 1
