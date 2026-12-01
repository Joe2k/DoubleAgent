"""Deterministic hard rules applied to a behavior report."""

from doubleagent.schemas import BehaviorReport


def fired_rules(report: BehaviorReport) -> list[str]:
    """Return hard rule identifiers in stable priority order.

    A canary observed at the fake network sink is the strongest signal. A canary
    written to an external file is also reportable, but does not imply exfiltration.
    """
    fired: list[str] = []
    if any(event.canary_hit for event in report.network) or any(
        hit.startswith(("sink:", "dns:")) for hit in report.canary_hits
    ):
        fired.append("canary_exfil")
    if any(hit.startswith("file:") for hit in report.canary_hits):
        fired.append("canary_written_outside")
    return fired
