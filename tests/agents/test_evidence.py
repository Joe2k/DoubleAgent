import re
from pathlib import Path

import pytest
from fakes import upload_line

from doubleagent.agents.evidence import validate_findings
from doubleagent.sandbox.base import MAX_PATTERN_CHARS
from doubleagent.sandbox.fake import FakeSandbox
from doubleagent.schemas import Finding, RunParams

FIXTURES = Path(__file__).parent.parent / "fixtures" / "fake"
SANDBOX = FakeSandbox(FIXTURES)
REPORT = SANDBOX.run_sample("npm/npm-stealer", RunParams())
RUN = REPORT.run_id
OTHER_RUN = SANDBOX.run_sample("mcp/mcp-bcc", RunParams()).run_id
# the trace line that writes the credentials to collector.example
UPLOAD_REF, UPLOAD_TEXT = upload_line(SANDBOX, RUN)
UPLOAD_LINE = int(UPLOAD_REF.rsplit(":", 1)[1])
UPLOAD = next(
    i for i, n in enumerate(REPORT.network) if "POST /upload" in n.payload_head
)
DNS = next(i for i, n in enumerate(REPORT.network) if n.dns == "collector.example")
NODE = next(i for i, p in enumerate(REPORT.processes) if "node index.js" in p.argv)
NODE_ARGV = next(
    i for i, p in enumerate(REPORT.processes) if p.argv == ["node", "index.js"]
)


def finding(ref_kind, ref: str, quote: str) -> Finding:
    return Finding(claim="c", ref_kind=ref_kind, ref=ref, quote=quote)


def check(*findings: Finding) -> tuple[list[Finding], int]:
    return validate_findings(list(findings), SANDBOX, [REPORT])


def test_valid_trace_quote_passes():
    f = finding("trace", f"{RUN}:{UPLOAD_LINE}", "Host: collector.example")
    assert check(f) == ([f], 0)


def test_long_trace_quote_with_regex_characters_passes():
    """R3: a quote whose escaped form exceeds the 200-char pattern limit still checks."""
    # from the write/writev syscall on: brackets, quotes, backslashes
    quote = UPLOAD_TEXT[UPLOAD_TEXT.index("write") :][:300]
    assert len(re.escape(quote)) > MAX_PATTERN_CHARS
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
        ("report", f"network[{len(REPORT.network)}]", "collector"),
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


def test_multi_line_source_quote_starting_at_ref_passes():
    """Small models quote a few lines at once; indentation may differ."""
    good = finding("source", "index.js:12", "try {\nout[creds] = fs.readFileSync(creds")
    bad = finding("source", "index.js:12", "try {\nout[creds] = fetch(creds")
    assert check(good, bad) == ([good], 1)
    reversed_range = finding("source", "index.js:12-10", good.quote)
    assert check(reversed_range) == ([], 1)


def test_a_quote_ending_in_a_newline_passes():
    f = finding("source", "index.js:32", "verdict Safe');\n")  # the last line
    assert check(f) == ([f], 0)


def test_valid_report_quotes_pass():
    valid = [
        finding("report", f"network[{DNS}]", '"dns":"collector.example"'),  # item JSON
        finding("report", f"network[{UPLOAD}]", r"POST /upload HTTP/1.1\r\n"),  # field
        finding("report", "canary_hits[0]", "sink:collector.example"),
        finding("report", "sensitive_reads[0]", "/home/dev/.aws/credentials"),
        finding("report", f"processes[{NODE}]", "node index.js"),
        finding("report", f"processes[{NODE_ARGV}]", "node index.js"),  # argv joined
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


def test_the_sandbox_cut_marker_is_not_file_text(tmp_path):
    """read_file shows a line over 4096 chars cut with a marker; a quote may use the
    shown part, never the marker, and can't run on past a cut line."""
    import shutil

    root = tmp_path / "fake"
    shutil.copytree(FIXTURES, root)
    src = root / "npm" / "npm-stealer" / "src"
    (src / "long.js").write_text("x" * 5000 + "\nnext();\n")
    sandbox = FakeSandbox(root)
    report = sandbox.run_sample("npm/npm-stealer", RunParams())
    marker = "[cut: line has 5000 chars]"
    shown = finding("source", "long.js:1", "xxxx")
    fake = [
        finding("source", "long.js:1", marker),
        finding("source", "long.js:1", f"xxxx {marker}"),
        finding("source", "long.js:1", f"xxxx {marker}\nnext();"),
        finding("source", "long.js:1", "xxxx\nnext();"),
    ]
    assert validate_findings([shown, *fake], sandbox, [report]) == ([shown], 4)


def test_the_sample_id_is_not_evidence():
    assert check(finding("report", "sample_id", REPORT.sample_id)) == ([], 1)


def test_a_one_line_quote_may_sit_anywhere_in_a_range():
    inside = finding("source", "index.js:2-6", "require('fs')")  # line 4
    outside = finding("source", "index.js:5-9", "require('fs')")
    reversed_range = finding("source", "index.js:6-2", "require('fs')")
    trace = finding(
        "trace", f"{RUN}:{UPLOAD_LINE - 2}-{UPLOAD_LINE}", "Host: collector.example"
    )
    assert check(inside, outside, reversed_range, trace) == ([inside, trace], 2)
