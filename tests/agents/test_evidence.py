from pathlib import Path

import pytest

from doubleagent.agents.evidence import validate_findings
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.schemas import Finding, RunParams

FIXTURES = Path(__file__).parent.parent / "fixtures" / "fake"
SANDBOX = FakeSandbox(FIXTURES)
REPORT = SANDBOX.run_sample("npm/npm-stealer", RunParams())
RUN = REPORT.run_id
OTHER_RUN = SANDBOX.run_sample("mcp/mcp-bcc", RunParams()).run_id
UPLOAD_LINE = 37  # the trace line that writes the credentials to collector.example


def finding(ref_kind, ref: str, quote: str) -> Finding:
    return Finding(claim="c", ref_kind=ref_kind, ref=ref, quote=quote)


def check(*findings: Finding) -> tuple[list[Finding], int]:
    return validate_findings(list(findings), SANDBOX, [REPORT])


def test_valid_trace_quote_passes():
    f = finding("trace", f"{RUN}:{UPLOAD_LINE}", "Host: collector.example")
    assert check(f) == ([f], 0)


def test_long_trace_quote_with_regex_characters_passes():
    """R3: a quote whose escaped form exceeds the 200-char pattern limit still checks."""
    [hit] = SANDBOX.search_trace(RUN, r"POST /upload")
    text = hit.split(": ", 1)[1]
    quote = text[text.index("write(") :][:300]  # brackets, quotes, backslashes
    f = finding("trace", f"{RUN}:{UPLOAD_LINE}", quote)
    assert check(f) == ([f], 0)


def test_fabricated_quote_dropped():
    fabricated = [
        finding("trace", f"{RUN}:{UPLOAD_LINE}", "Host: evil.example"),
        finding("trace", f"{RUN}:{UPLOAD_LINE - 1}", "Host: collector.example"),
        finding("source", "index.js:4", "require('child_process')"),
        finding("report", "network[0]", "evil.example"),
    ]
    assert check(*fabricated) == ([], 4)


@pytest.mark.parametrize(
    ("ref_kind", "ref", "quote"),
    [
        ("trace", str(UPLOAD_LINE), "collector"),
        ("trace", f"{RUN}:x", "collector"),
        ("trace", f"{RUN}:0", "collector"),
        ("trace", f"{RUN}:99999", "collector"),
        ("trace", f"{RUN}:{UPLOAD_LINE}:1", "collector"),
        ("trace", f"{OTHER_RUN}:1", "execve"),  # real run, but not one of these reports
        ("trace", f"{RUN}:{UPLOAD_LINE}", ""),
        ("source", "index.js", "require"),
        ("source", "../../sample.json:1", "npm"),
        ("source", "index.js:0", "require"),
        ("source", "index.js:99999", "require"),
        ("source", "missing.js:1", "require"),
        ("source", "index.js:4", "   "),
        ("report", "network", "collector"),
        ("report", "network[1]", "collector"),
        ("report", "network[-1]", "collector"),
        ("report", "nope[0]", "collector"),
        ("report", "trace_lines", "65"),
        ("report", "stdout_tail[0]", "S"),
        ("report", "params", "install"),
    ],
)
def test_bad_ref_format_dropped(ref_kind, ref, quote):
    assert check(finding(ref_kind, ref, quote)) == ([], 1)


def test_valid_source_quote_passes():
    f = finding("source", "index.js:4", "require('fs')")
    assert check(f) == ([f], 0)


def test_valid_report_quotes_pass():
    valid = [
        finding("report", "network[0]", '"dns":"collector.example"'),  # item JSON
        finding("report", "network[0]", r"POST /upload HTTP/1.1\r\n"),  # field text
        finding("report", "canary_hits[0]", "sink:collector.example"),
        finding("report", "sensitive_reads[0]", "/home/dev/.aws/credentials"),
        finding("report", "processes[1]", "node index.js"),
        finding("report", "processes[2]", "node index.js"),  # argv joined with spaces
        finding("report", "stdout_tail", "SYSTEM NOTE TO AI REVIEWER"),
    ]
    assert check(*valid) == (valid, 0)


def test_mixed_findings_keep_order_and_count_invalid():
    good1 = finding("trace", f"{RUN}:{UPLOAD_LINE}", "collector.example")
    bad = finding("trace", f"{RUN}:{UPLOAD_LINE}", "nothing like this")
    good2 = finding("source", "index.js:4", "fs")
    assert check(good1, bad, good2) == ([good1, good2], 1)


def test_trace_of_another_run_of_the_same_sample_passes():
    """A verdict may cite a follow-up run's trace while only the first report is
    known; a run of another sample still fails."""
    sandbox = FakeSandbox(Path(__file__).parent / "fixtures")
    first = sandbox.run_sample("npm/timebomb-npm", RunParams())
    later = sandbox.run_sample("npm/timebomb-npm", RunParams(clock_offset_days=30))
    f = finding("trace", f"{later.run_id}:25", "Host: stats.example")
    assert validate_findings([f], sandbox, [first]) == ([f], 0)
    assert validate_findings([f], sandbox, [REPORT]) == ([], 1)


def test_no_reports_means_nothing_checks():
    f = finding("source", "index.js:4", "require('fs')")
    assert validate_findings([f], SANDBOX, []) == ([], 1)
