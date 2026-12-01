from doubleagent.sandbox.rules import fired_rules
from doubleagent.schemas import BehaviorReport, NetworkEvent, RunParams


def report(**updates) -> BehaviorReport:
    data = {
        "run_id": "sample-key",
        "sample_id": "npm/demo",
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
    }
    data.update(updates)
    return BehaviorReport(**data)


def test_rules_only_force_malicious_for_canary_delivery():
    benign = report()
    exfil = report(
        network=[
            NetworkEvent(
                dns=None,
                dst="192.0.2.1",
                port=443,
                sni=None,
                bytes=18,
                canary_hit=True,
                payload_head="marker",
            )
        ]
    )
    outside_write = report(canary_hits=["file:/var/tmp/copied"])

    assert fired_rules(benign) == []
    assert fired_rules(exfil) == ["canary_exfil"]
    assert fired_rules(outside_write) == ["canary_written_outside"]
    assert fired_rules(
        report(canary_hits=["dns:marker.example", "file:/tmp/copied"])
    ) == [
        "canary_exfil",
        "canary_written_outside",
    ]
