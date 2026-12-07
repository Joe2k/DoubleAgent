"""Evidence check: drop findings whose quote is not really at the place they cite.

A finding is valid when its (non-blank) quote is a substring of the text at its ref:
- trace `<run_id>:<line>`: that line as `search_trace` returns it; run_id must be a
  run of a reported sample (it starts with `<sha256[:12]>-` of one of the reports'
  run_ids), so a verdict may cite a follow-up run the caller has no report for. With a
  shared sandbox cache this includes runs another arm ordered for the same sample;
  they are still real evidence about it, so they count.
  `search_trace` refuses unknown runs, so made-up ids still fail.
- source `<relpath>:<line>`: that line as `read_file` returns it (without its cut
  marker). A quote of several lines must start on that line; their indentation is not
  compared. With a line range (`:13-14`, at most MAX_RANGE_LINES) on either kind, a
  one-line quote may be on any line of it; a longer one starts on its first line.
- report `<field>[<i>]`: item i of a list field of any report; a string item as is, an
  object item (e.g. a `NetworkEvent`) as its JSON, any of its string fields, or any
  list-of-string field joined with spaces (a process's argv as a command line).
  report `<field>` with no index: a string field (`stdout_tail`).
"""

import re

from pydantic import BaseModel

from doubleagent.sandbox.base import MAX_PATTERN_CHARS, Sandbox, SandboxError
from doubleagent.schemas import BehaviorReport, Finding

# Small models cite ranges (`index.js:13-14`): a one-line quote may be on any line of
# one, a longer quote starts on its first line.
_LINE_REF = re.compile(r"(.+):([1-9][0-9]*)(?:-([1-9][0-9]*))?")
MAX_RANGE_LINES = 50


def _lines(m: re.Match) -> range:
    """The lines a ref names: one, or its range (empty when reversed or too long)."""
    first = int(m[2])
    last = int(m[3]) if m[3] else first
    return range(first, last + 1) if last - first < MAX_RANGE_LINES else range(0)


_REPORT_REF = re.compile(r"([a-z_]+)(?:\[([0-9]+)\])?")


def validate_findings(
    findings: list[Finding], sandbox: Sandbox, reports: list[BehaviorReport]
) -> tuple[list[Finding], int]:
    """The valid findings, in order, and the number of invalid ones. Never raises on
    bad findings: a malformed ref or a sandbox refusal makes that finding invalid."""
    valid = [f for f in findings if _is_valid(f, sandbox, reports)]
    return valid, len(findings) - len(valid)


def _is_valid(f: Finding, sandbox: Sandbox, reports: list[BehaviorReport]) -> bool:
    if not f.quote.strip():
        return False
    try:
        match f.ref_kind:
            case "trace":
                sample_prefixes = tuple({r.run_id.split("-")[0] + "-" for r in reports})
                return _in_trace(f, sandbox, sample_prefixes)
            case "source":
                return _in_source(f, sandbox, {r.sample_id for r in reports})
            case "report":
                return _in_report(f, reports)
    except SandboxError:
        return False


def _in_trace(f: Finding, sandbox: Sandbox, sample_prefixes: tuple[str, ...]) -> bool:
    m = _LINE_REF.fullmatch(f.ref)
    if not m or not m[1].startswith(sample_prefixes):
        return False
    run_id = m[1]
    # ponytail: search returns at most MAX_SEARCH_RESULTS lines, so a quote prefix that
    # matches 50+ earlier lines drops a true finding; add a by-line trace read if seen.
    hits = sandbox.search_trace(run_id, _escaped_prefix(f.quote))
    for line in _lines(m):
        prefix = f"{run_id}:{line}: "
        if any(h.startswith(prefix) and f.quote in h[len(prefix) :] for h in hits):
            return True
    return False


def _escaped_prefix(quote: str) -> str:
    """`re.escape` of the longest leading part of `quote` that fits the pattern limit."""
    pattern = ""
    for ch in quote:
        escaped = re.escape(ch)
        if len(pattern) + len(escaped) > MAX_PATTERN_CHARS:
            break
        pattern += escaped
    return pattern


def _in_source(f: Finding, sandbox: Sandbox, sample_ids: set[str]) -> bool:
    m = _LINE_REF.fullmatch(f.ref)
    if not m:
        return False
    path, line, lines = m[1], int(m[2]), _lines(m)
    whole = f.quote.rstrip("\n")  # a copied line often keeps its newline
    quote_lines = whole.split("\n")
    if not lines:
        return False
    if len(quote_lines) == 1:
        for sample_id in sample_ids:
            listed = sandbox.read_file(sample_id, path, lines[0], lines[-1]).split("\n")
            for n, got in zip(lines, listed, strict=False):
                if whole in _uncut(got.removeprefix(f"{n}: "))[0]:
                    return True
        return False
    # A multi-line quote starts at `line`; indentation is not compared.
    end = line + len(quote_lines) - 1
    quote = "\n".join(q.strip() for q in quote_lines)
    for sample_id in sample_ids:
        listed = sandbox.read_file(sample_id, path, line, end).split("\n")
        shown = []
        for n, got in zip(range(line, end + 1), listed, strict=False):
            text, cut = _uncut(got.removeprefix(f"{n}: "))
            shown.append(text.strip())
            if cut:  # the rest of this line is unknown: a quote can't run past it
                break
        text = "\n".join(shown)
        if quote_lines[0].strip() and _starts_on_first_line(quote, text):
            return True
    return False


_CUT_MARK = re.compile(r" \[cut: line has [0-9]+ chars\]$")


def _uncut(shown: str) -> tuple[str, bool]:
    """A line as `read_file` showed it without `text.cut_line`'s marker, and whether it
    was cut: the marker is the sandbox's, never file text."""
    text = _CUT_MARK.sub("", shown)
    return text, text != shown


def _starts_on_first_line(quote: str, text: str) -> bool:
    """`quote` is in `text` and begins on its first line."""
    at = text.find(quote)
    return at != -1 and "\n" not in text[:at]


def _in_report(f: Finding, reports: list[BehaviorReport]) -> bool:
    m = _REPORT_REF.fullmatch(f.ref)
    # sample_id is the package's name, not behavior; quoting it could carry the id.
    if not m or m[1] not in BehaviorReport.model_fields or m[1] == "sample_id":
        return False
    field, index = m[1], m[2]
    for report in reports:
        value = getattr(report, field)
        if index is None:
            texts = [value] if isinstance(value, str) else []
        elif isinstance(value, list) and int(index) < len(value):
            texts = _report_item_texts(value[int(index)])
        else:
            texts = []
        if any(f.quote in t for t in texts):
            return True
    return False


def _report_item_texts(item: object) -> list[str]:
    if isinstance(item, BaseModel):
        fields = []
        for v in item.model_dump().values():
            if isinstance(v, str):
                fields.append(v)
            elif isinstance(v, list) and all(isinstance(x, str) for x in v):
                fields.append(" ".join(v))  # argv as a command line: "node index.js"
        return [item.model_dump_json(), *fields]
    return [str(item)]
