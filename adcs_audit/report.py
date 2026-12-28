"""
Reporting: a readable (optionally colored) console report, a machine-readable JSON
report, and a Markdown report. All three render the same Finding objects.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from typing import Dict, List, TextIO

from . import __version__
from .model import AuditContext, Finding, Severity

_COLORS = {
    Severity.CRITICAL: "\033[1;31m",  # bold red
    Severity.HIGH: "\033[0;31m",      # red
    Severity.MEDIUM: "\033[0;33m",    # yellow
    Severity.LOW: "\033[0;36m",       # cyan
    Severity.INFO: "\033[0;37m",      # grey
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def _use_color(stream: TextIO, force: bool) -> bool:
    if force:
        return True
    return hasattr(stream, "isatty") and stream.isatty()


def _c(text: str, color: str, enabled: bool) -> str:
    return f"{color}{text}{_RESET}" if enabled else text


def sort_findings(findings: List[Finding]) -> List[Finding]:
    def esc_num(f: Finding) -> int:
        digits = "".join(ch for ch in f.esc_id if ch.isdigit())
        return int(digits) if digits else 999
    return sorted(findings, key=lambda f: (-int(f.severity), esc_num(f), f.object_name))


def has_critical(findings: List[Finding]) -> bool:
    return any(f.severity == Severity.CRITICAL for f in findings)


# ---------------------------------------------------------------------------
# Console
# ---------------------------------------------------------------------------


def render_console(
    findings: List[Finding],
    ctx: AuditContext,
    stream: TextIO = sys.stdout,
    force_color: bool = False,
    no_color: bool = False,
) -> None:
    color = False if no_color else _use_color(stream, force_color)
    w = stream.write

    enf = ctx.enforcement
    w(_c("\n== adcs-audit ==", _BOLD, color) + f"  v{__version__}\n")
    w(f"Domain            : {ctx.domain or '(unknown)'}\n")
    w(f"Domain SID        : {ctx.domain_sid or '(unknown)'}\n")
    w(f"Enforcement source: {enf.source}\n")
    w(f"KDC strong binding: {enf.kdc_mode} "
      f"(StrongCertificateBindingEnforcement={enf.strong_binding_enforcement if enf.strong_binding_enforcement is not None else 'absent/unread'})\n")
    cmm = hex(enf.certificate_mapping_methods) if enf.certificate_mapping_methods is not None else "absent/unread"
    w(f"Schannel mapping  : CertificateMappingMethods={cmm} (weak 0x4 bit set: {enf.schannel_weak_upn})\n")

    counts = Counter(f.severity for f in findings)
    summary = "  ".join(
        _c(f"{s.label}:{counts.get(s, 0)}", _COLORS[s], color) for s in SEVERITY_ORDER
    )
    w("\nFindings by severity: " + summary + "\n")

    if ctx.collection_notes:
        w(_c("\nCollection notes (what could not be fully checked):\n", _BOLD, color))
        for n in ctx.collection_notes:
            w(f"  - {n}\n")

    for sev in SEVERITY_ORDER:
        group = [f for f in sort_findings(findings) if f.severity == sev]
        if not group:
            continue
        w("\n" + _c(f"================ {sev.label} ({len(group)}) ================", _COLORS[sev] + _BOLD, color) + "\n")
        for f in group:
            _render_one(f, w, color)


def _render_one(f: Finding, w, color: bool) -> None:
    tag = _c(f"[{f.severity.label}] {f.esc_id}", _COLORS[f.severity] + _BOLD, color)
    w(f"\n{tag}  {f.title}\n")
    w(f"  Object      : {f.object_name}")
    if f.object_dn:
        w(_c(f"  ({f.object_dn})", _DIM, color))
    w("\n")
    w(f"  What        : {f.summary}\n")
    if f.base_severity != f.severity or f.enforcement_dependent:
        w(f"  Base rating : {f.base_severity.label} (live on any DC) -> graded {f.severity.label}\n")
    if f.grading_note:
        w(f"  Grading     : {f.grading_note}\n")
    if f.principals:
        w(f"  Who         : {', '.join(f.principals)}\n")
    if f.evidence:
        w("  Evidence    :\n")
        for k, v in f.evidence.items():
            w(f"                - {k}: {_fmt(v)}\n")
    if f.remediation:
        w(f"  Fix         : {f.remediation}\n")
    if f.detection_events:
        w("  Detect      :\n")
        for ev in f.detection_events:
            w(f"                - {ev}\n")
    for r in f.remarks:
        w(_c(f"  Note        : {r}\n", _DIM, color))


def _fmt(v) -> str:
    if isinstance(v, dict):
        return ", ".join(f"{k}={_fmt(val)}" for k, val in v.items())
    if isinstance(v, list):
        return "[" + ", ".join(str(x) for x in v) + "]"
    return str(v)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def build_json(findings: List[Finding], ctx: AuditContext) -> dict:
    counts = Counter(f.severity.label for f in findings)
    return {
        "tool": "adcs-audit",
        "version": __version__,
        "read_only": True,
        "domain": ctx.domain,
        "domain_sid": ctx.domain_sid,
        "enforcement": ctx.enforcement.to_dict(),
        "collection_notes": ctx.collection_notes,
        "summary": {s.label: counts.get(s.label, 0) for s in SEVERITY_ORDER},
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }


def render_json(findings: List[Finding], ctx: AuditContext, stream: TextIO = sys.stdout) -> None:
    json.dump(build_json(findings, ctx), stream, indent=2, default=str)
    stream.write("\n")


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def render_markdown(findings: List[Finding], ctx: AuditContext, stream: TextIO = sys.stdout) -> None:
    w = stream.write
    enf = ctx.enforcement
    w(f"# adcs-audit report\n\n")
    w(f"- **Domain:** {ctx.domain}\n- **Domain SID:** {ctx.domain_sid}\n")
    w(f"- **Enforcement source:** {enf.source}\n")
    w(f"- **KDC strong binding:** {enf.kdc_mode} "
      f"(`StrongCertificateBindingEnforcement`={enf.strong_binding_enforcement if enf.strong_binding_enforcement is not None else 'absent/unread'})\n")
    cmm = hex(enf.certificate_mapping_methods) if enf.certificate_mapping_methods is not None else "absent/unread"
    w(f"- **Schannel:** `CertificateMappingMethods`={cmm} (weak 0x4 bit: {enf.schannel_weak_upn})\n\n")

    counts = Counter(f.severity.label for f in findings)
    w("| Severity | Count |\n|---|---|\n")
    for s in SEVERITY_ORDER:
        w(f"| {s.label} | {counts.get(s.label, 0)} |\n")
    w("\n")

    if ctx.collection_notes:
        w("## Collection notes\n\n")
        for n in ctx.collection_notes:
            w(f"- {n}\n")
        w("\n")

    for sev in SEVERITY_ORDER:
        group = [f for f in sort_findings(findings) if f.severity == sev]
        if not group:
            continue
        w(f"## {sev.label} ({len(group)})\n\n")
        for f in group:
            w(f"### {f.esc_id} - {f.title}\n\n")
            w(f"- **Object:** {f.object_name}{(' - `' + f.object_dn + '`') if f.object_dn else ''}\n")
            w(f"- **What:** {f.summary}\n")
            if f.base_severity != f.severity or f.enforcement_dependent:
                w(f"- **Base rating:** {f.base_severity.label} (live on any DC) → graded **{f.severity.label}**\n")
            if f.grading_note:
                w(f"- **Grading:** {f.grading_note}\n")
            if f.principals:
                w(f"- **Who can reach it:** {', '.join(f.principals)}\n")
            if f.evidence:
                w("- **Evidence:**\n")
                for k, v in f.evidence.items():
                    w(f"  - `{k}`: {_fmt(v)}\n")
            if f.remediation:
                w(f"- **Fix:** {f.remediation}\n")
            if f.detection_events:
                w("- **Detection:**\n")
                for ev in f.detection_events:
                    w(f"  - {ev}\n")
            for r in f.remarks:
                w(f"- _Note:_ {r}\n")
            if f.references:
                w(f"- **References:** {', '.join(f.references)}\n")
            w("\n")
