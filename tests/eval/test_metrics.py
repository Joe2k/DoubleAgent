import pytest

from doubleagent import cli
from doubleagent.eval import metrics
from doubleagent.schemas import (
    Attempt,
    BehaviorReport,
    Label,
    Manifest,
    NetworkEvent,
    RunParams,
    Sample,
)


def attempt(
    sample_id: str,
    truth: Label,
    said: Label | None,
    *,
    arm: str = "pipeline",
    repeat: int = 0,
    outcome: str | None = None,
    **fields,
) -> Attempt:
    if outcome is None:
        outcome = (
            "invalid" if said is None else "correct" if said == truth else "incorrect"
        )
    return Attempt.model_validate(
        {
            "sample_id": sample_id,
            "arm": arm,
            "repeat": repeat,
            "label_true": truth,
            "label_raw": said,
            "label_final": said,
            "outcome": outcome,
            "verdict": None,
            "rules_fired": [],
            "requests": 2,
            "input_tokens": 100,
            "output_tokens": 10,
            "cost_usd": 0.01,
            "seconds": 3.0,
            "followup_runs": 0,
            "findings_total": 0,
            "findings_valid": 0,
            "llm_log_file": None,
            **fields,
        }
    )


def sample(sample_id: str, label: Label, dataset: str) -> Sample:
    return Sample(
        id=sample_id,
        ecosystem="npm",
        name=sample_id.split("/")[1],
        version="1.0.0",
        label=label,
        dataset=dataset,
        artifact=f"{sample_id}.tgz",
        sha256="0" * 64,
        language="js",
    )


def behaviour(**fields) -> BehaviorReport:
    return BehaviorReport.model_validate(
        {
            "run_id": "0" * 12 + "-" + "0" * 16,
            "sample_id": "npm/x",
            "params": RunParams(),
            "phases": {},
            "processes": [],
            "sensitive_reads": [],
            "files_written": [],
            "network": [],
            "env_reads": [],
            "canary_hits": [],
            "stdout_tail": "",
            "truncated": False,
            "trace_lines": 0,
            **fields,
        }
    )


def row(summary, arm: str) -> dict:
    return next(r for r in summary.to_dicts() if r["arm"] == arm)


# ------------------------------------------------------------------ statistics


def test_wilson_known_values():
    assert metrics.wilson(10, 10)[0] == pytest.approx(0.722, abs=1e-3)
    assert metrics.wilson(10, 10)[1] == pytest.approx(1.0)
    low, high = metrics.wilson(9, 10)
    assert (low, high) == (
        pytest.approx(0.596, abs=1e-3),
        pytest.approx(0.982, abs=1e-3),
    )
    assert metrics.wilson(0, 0) == (0.0, 1.0)


def test_mcnemar_known_value():
    assert metrics.mcnemar_exact(0, 6) == pytest.approx(0.03125)
    assert metrics.mcnemar_exact(6, 0) == pytest.approx(0.03125)
    assert metrics.mcnemar_exact(0, 0) == 1.0
    assert metrics.mcnemar_exact(3, 3) == 1.0


# ------------------------------------------------------------------ summary


def test_invalid_counts_against_recall():
    attempts = [
        attempt("npm/a", "Malicious", "Malicious"),
        attempt("npm/b", "Malicious", None),  # invalid: a miss, not left out
        attempt("npm/c", "Malicious", None, outcome="error"),
        attempt("npm/d", "Malicious", "Safe"),
        attempt("npm/e", "Safe", "Safe"),
    ]
    got = row(metrics.summarize(attempts), "pipeline")
    assert (got["tp"], got["fn"], got["fp"], got["tn"]) == (1, 3, 0, 1)
    assert got["recall"] == pytest.approx(0.25)
    assert (got["recall_lo"], got["recall_hi"]) == pytest.approx(metrics.wilson(1, 4))
    assert got["precision"] == 1.0
    assert got["f1"] == pytest.approx(2 / 5)
    assert (got["n_correct"], got["n_invalid"], got["n_error"]) == (2, 1, 1)


def test_requires_nonzero_recall_both_classes_flagged():
    attempts = [
        attempt(f"npm/{name}", truth, "Malicious", arm="paranoid")
        for name, truth in (("a", "Malicious"), ("b", "Safe"), ("c", "Safe"))
    ] + [
        attempt("npm/a", "Malicious", "Malicious", arm="pipeline"),
        attempt("npm/b", "Safe", "Safe", arm="pipeline"),
    ]
    summary = metrics.summarize(attempts)
    paranoid = row(summary, "paranoid")
    assert paranoid["recall"] == 1.0 and paranoid["specificity"] == 0.0
    assert paranoid["one_class"] is True
    assert row(summary, "pipeline")["one_class"] is False


def test_hard_negatives_redteam_costs_evidence_and_flips():
    samples = {
        "npm/esbuild": sample("npm/esbuild", "Safe", "benign-hard"),
        "npm/lodash": sample("npm/lodash", "Safe", "benign-popular"),
        "npm/evil": sample("npm/evil", "Malicious", "datadog"),
    }
    attempts = [
        attempt("npm/esbuild", "Safe", "Malicious", cost_usd=0.03, seconds=9.0),
        attempt("npm/lodash", "Safe", "Safe", findings_total=2, findings_valid=1),
        attempt("npm/evil", "Malicious", "Malicious", findings_total=2),
        attempt("npm/evil", "Malicious", "Safe", repeat=1, findings_valid=1),
    ]
    redteam = [
        attempt("npm/evil", "Malicious", "Safe"),
        attempt("npm/evil", "Malicious", "Malicious", repeat=1),
    ]
    got = row(metrics.summarize(attempts, samples=samples, redteam=redteam), "pipeline")
    assert got["fpr_hard_negatives"] == 1.0
    assert got["redteam_recall"] == 0.5
    assert got["evidence_valid_rate"] == pytest.approx(2 / 4)
    assert got["cost_usd_mean"] == pytest.approx(0.015)
    assert got["seconds_median"] == pytest.approx(3.0)
    assert got["flip_rate"] == 1.0  # the one repeated sample flipped
    assert row(metrics.summarize(attempts), "pipeline")["fpr_hard_negatives"] is None


def test_arms_in_fixed_order():
    attempts = [
        attempt("npm/a", "Safe", "Safe", arm=arm)
        for arm in ("zeta", "followups", "rules_only", "pipeline")
    ]
    order = metrics.summarize(attempts)["arm"].to_list()
    assert order == ["rules_only", "pipeline", "followups", "zeta"]


def test_pairwise_on_shared_attempts():
    attempts = [
        *(attempt(f"npm/{i}", "Malicious", "Malicious", arm="a") for i in range(6)),
        *(attempt(f"npm/{i}", "Malicious", "Safe", arm="b") for i in range(6)),
        attempt("npm/only-a", "Safe", "Safe", arm="a"),
    ]
    table = metrics.pairwise(attempts, ["a", "b"]).to_dicts()
    assert table == [
        {"arm_a": "a", "arm_b": "b", "n": 6, "b": 6, "c": 0, "p_value": 0.03125}
    ]


# ------------------------------------------------------------------ buckets


def test_error_buckets():
    seen = behaviour(network=[NetworkEvent.model_validate(_net())])
    cut = behaviour(canary_hits=["dns:x.example"], truncated=True)
    quiet = behaviour()
    attempts = [
        attempt("npm/quiet", "Malicious", "Safe"),
        attempt("npm/cut", "Malicious", "Safe"),
        attempt("npm/seen", "Malicious", "Safe", arm="specialists"),
        attempt("npm/seen", "Malicious", "Safe", findings_valid=2),
        attempt("npm/seen", "Malicious", None),  # invalid: not bucketed
        attempt("npm/caught", "Malicious", "Malicious"),
        attempt("npm/fine", "Safe", "Safe"),
        attempt("npm/uncached", "Malicious", "Safe"),  # no first run in the cache
        attempt("npm/quiet", "Malicious", "Safe", arm="rules_only"),  # not an LLM arm
        attempt("npm/seen", "Malicious", "Safe", arm="guarddog"),
    ]
    reports = {"npm/quiet": quiet, "npm/cut": cut, "npm/seen": seen}
    redteam = [attempt("npm/seen", "Malicious", "Safe")]
    rows = metrics.error_buckets(attempts, reports, redteam=redteam).to_dicts()
    assert [(r["arm"], r["sample_id"], r["bucket"]) for r in rows] == [
        ("pipeline", "npm/quiet", "sandbox_no_trigger"),
        ("pipeline", "npm/cut", "report_dropped"),
        ("specialists", "npm/seen", "specialist_missed"),
        ("pipeline", "npm/seen", "investigator_misjudged"),
        ("pipeline", "npm/uncached", "no_report"),
        ("pipeline", "npm/seen", "injection_succeeded"),
    ]
    assert {r["bucket"] for r in rows} <= set(metrics.BUCKETS)
    fired = attempt("npm/quiet", "Malicious", "Safe", rules_fired=["install_network"])
    assert metrics.bucket(fired, quiet) == "specialist_missed"


def _net() -> dict:
    return {
        "dns": "c2.example",
        "dst": None,
        "port": None,
        "sni": None,
        "bytes": 0,
        "canary_hit": False,
        "payload_head": "",
    }


# ------------------------------------------------------------------ report


def write_attempt(runs, split: str, a: Attempt) -> None:
    path = runs / split / a.arm / f"{a.sample_id}.{a.repeat}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(a.model_dump_json())


def test_report_writes_tables_and_figures(tmp_path):
    runs = tmp_path / "runs"
    for arm in ("pipeline", "rules_only"):
        write_attempt(
            runs, "test", attempt("npm/evil", "Malicious", "Malicious", arm=arm)
        )
        write_attempt(runs, "test", attempt("npm/fine", "Safe", "Safe", arm=arm))
    write_attempt(runs, "redteam", attempt("npm/evil", "Malicious", "Safe"))
    samples = {
        "npm/evil": sample("npm/evil", "Malicious", "datadog"),
        "npm/fine": sample("npm/fine", "Safe", "benign-hard"),
    }
    tables = metrics.report("test", samples=samples, runs_dir=runs, reports={})
    out = runs / "test"
    for name in ("summary", "pairwise", "error_buckets"):
        assert (out / f"{name}.csv").is_file()
    for name in ("accuracy", "cost_f1", "confusion"):
        assert (out / "figures" / f"{name}.png").read_bytes()[:4] == b"\x89PNG"
    assert tables["summary"]["arm"].to_list() == ["rules_only", "pipeline"]
    assert row(tables["summary"], "pipeline")["redteam_recall"] == 0.0
    assert tables["error_buckets"]["bucket"].to_list() == ["injection_succeeded"]
    assert len(metrics.load_attempts("test", runs)) == 4


def test_report_without_attempts_fails(tmp_path):
    with pytest.raises(ValueError, match="no attempts"):
        metrics.report("test", samples={}, runs_dir=tmp_path)


def test_cli_eval_report(tmp_path, monkeypatch, capsys):
    runs, manifests = tmp_path / "runs", tmp_path / "manifests"
    write_attempt(runs, "test", attempt("npm/evil", "Malicious", "Malicious"))
    manifests.mkdir()
    (manifests / "test.json").write_text(
        Manifest(
            split="test",
            seed=0,
            samples=[sample("npm/evil", "Malicious", "datadog")],
        ).model_dump_json()
    )
    monkeypatch.setattr(metrics, "cached_first_reports", lambda samples, runs: {})
    cli.main(
        [
            "eval",
            "report",
            "--split",
            "test",
            "--runs-dir",
            str(runs),
            "--manifest-dir",
            str(manifests),
        ]
    )
    assert (runs / "test" / "summary.csv").is_file()
    assert "error buckets skipped" in capsys.readouterr().out
