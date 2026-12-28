"""
Reporting: a readable (optionally colored) console report, a machine-readable JSON
report, and a Markdown report. All three render the same Finding objects.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from typing import Dict, List, Optional, TextIO

from . import __version__, testplan
from .model import AuditContext, Finding, Severity
from .testplan import AUTHORIZED_USE_NOTICE, CERTIFY_NOTE, PLACEHOLDERS, ExploitPlan, PlanEnv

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

# Colors for the test-mode exploitation-plan "kind" tag.
_KIND_COLORS = {
    "live": _COLORS[Severity.CRITICAL],
    "conditional": _COLORS[Severity.MEDIUM],
    "manual": _COLORS[Severity.LOW],
    "none": _DIM,
}
_KIND_LABEL = {
    "live": "LIVE",
    "conditional": "CONDITIONAL",
    "manual": "MANUAL STEP REQUIRED",
    "none": "NO ATTACK",
}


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
    test_mode: bool = False,
    dc_ip: Optional[str] = None,
    dc_host: Optional[str] = None,
) -> None:
    color = False if no_color else _use_color(stream, force_color)
    w = stream.write

    env = PlanEnv.build(ctx, findings, dc_ip=dc_ip, dc_host=dc_host) if test_mode else None

    enf = ctx.enforcement
    w(_c("\n== adcs-audit ==", _BOLD, color) + f"  v{__version__}" + (_c("  [TEST MODE]", _KIND_COLORS["live"] + _BOLD, color) if test_mode else "") + "\n")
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

    if test_mode and env is not None:
        _render_test_header_console(env, w, color)

    for sev in SEVERITY_ORDER:
        group = [f for f in sort_findings(findings) if f.severity == sev]
        if not group:
            continue
        w("\n" + _c(f"================ {sev.label} ({len(group)}) ================", _COLORS[sev] + _BOLD, color) + "\n")
        for f in group:
            _render_one(f, w, color)
            if test_mode and env is not None:
                _render_plan_console(testplan.build_plan(f, env), w, color)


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
# Console - test-mode exploitation plans
# ---------------------------------------------------------------------------


def _render_test_header_console(env: PlanEnv, w, color: bool) -> None:
    w("\n" + _c("################ TEST MODE - EXPLOITATION PLAYBOOK ################", _KIND_COLORS["live"] + _BOLD, color) + "\n")
    w(_c("AUTHORIZED TESTING ONLY. ", _BOLD, color) + AUTHORIZED_USE_NOTICE[len("AUTHORIZED TESTING ONLY. "):] + "\n")
    w(_c("Note: ", _DIM, color) + CERTIFY_NOTE + "\n")
    w(_c("\nEnumerate first:\n", _BOLD, color))
    w(f"  certipy find -u <attacker-user>@{env.dns_domain} -p '<attacker-password>' -dc-ip {env.dc_ip} -stdout -vulnerable\n")
    w(_c("\nPlaceholders used across the plans below (fill with the values you control):\n", _BOLD, color))
    for ph, desc in PLACEHOLDERS.items():
        w(f"  {ph:<34} {desc}\n")


def _kind_tag(kind: str, color: bool) -> str:
    return _c(f"[{_KIND_LABEL.get(kind, kind.upper())}]", _KIND_COLORS.get(kind, _DIM) + _BOLD, color)


def _render_plan_console(plan: ExploitPlan, w, color: bool) -> None:
    w("  " + _c("Exploitation plan ", _BOLD, color) + _kind_tag(plan.kind, color) + _c(f"  {plan.headline}\n", _DIM, color))
    for pc in plan.preconditions:
        w(f"    Needs : {pc}\n")
    ph = plan.placeholders
    if ph:
        w(f"    Fill  : {', '.join(ph)}\n")
    if plan.commands:
        w("    Commands:\n")
        for i, cmd in enumerate(plan.commands, 1):
            if cmd.tool == "manual":
                w(_c(f"      {cmd.text}\n", _DIM, color))
                w(_c(f"         ({cmd.note})\n", _DIM, color))
            else:
                w(f"      {i}. {cmd.text}\n")
                w(_c(f"         # {cmd.note}\n", _DIM, color))
    if plan.certify:
        w("    Windows (Certify) alternative:\n")
        for cmd in plan.certify:
            w(f"      - {cmd.text}\n")
            w(_c(f"         # {cmd.note}\n", _DIM, color))
    for n in plan.notes:
        w(_c(f"    Note  : {n}\n", _DIM, color))
    w("\n")


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def build_json(
    findings: List[Finding],
    ctx: AuditContext,
    test_mode: bool = False,
    dc_ip: Optional[str] = None,
    dc_host: Optional[str] = None,
) -> dict:
    counts = Counter(f.severity.label for f in findings)
    env = PlanEnv.build(ctx, findings, dc_ip=dc_ip, dc_host=dc_host) if test_mode else None

    finding_dicts = []
    for f in sort_findings(findings):
        d = f.to_dict()
        if env is not None:
            d["exploit_plan"] = testplan.build_plan(f, env).to_dict()
        finding_dicts.append(d)

    out = {
        "tool": "adcs-audit",
        "version": __version__,
        "read_only": True,
        "domain": ctx.domain,
        "domain_sid": ctx.domain_sid,
        "enforcement": ctx.enforcement.to_dict(),
        "collection_notes": ctx.collection_notes,
        "summary": {s.label: counts.get(s.label, 0) for s in SEVERITY_ORDER},
        "findings": finding_dicts,
    }
    # Audit mode leaves the JSON schema byte-for-byte as v0.1.0; the mode marker and
    # the playbook fields are only added in test mode.
    if test_mode:
        out["mode"] = "test"
        out["authorized_use_notice"] = AUTHORIZED_USE_NOTICE
        out["certify_note"] = CERTIFY_NOTE
        out["placeholder_glossary"] = PLACEHOLDERS
    return out


def render_json(
    findings: List[Finding],
    ctx: AuditContext,
    stream: TextIO = sys.stdout,
    test_mode: bool = False,
    dc_ip: Optional[str] = None,
    dc_host: Optional[str] = None,
) -> None:
    json.dump(build_json(findings, ctx, test_mode=test_mode, dc_ip=dc_ip, dc_host=dc_host), stream, indent=2, default=str)
    stream.write("\n")


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def render_markdown(
    findings: List[Finding],
    ctx: AuditContext,
    stream: TextIO = sys.stdout,
    test_mode: bool = False,
    dc_ip: Optional[str] = None,
    dc_host: Optional[str] = None,
) -> None:
    w = stream.write
    env = PlanEnv.build(ctx, findings, dc_ip=dc_ip, dc_host=dc_host) if test_mode else None
    enf = ctx.enforcement
    title = "adcs-audit report - test mode (exploitation playbook)" if test_mode else "adcs-audit report"
    w(f"# {title}\n\n")
    if test_mode:
        _render_test_header_markdown(env, w)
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
            if test_mode and env is not None:
                _render_plan_markdown(testplan.build_plan(f, env), w)


# ---------------------------------------------------------------------------
# Markdown - test-mode exploitation plans
# ---------------------------------------------------------------------------


def _render_test_header_markdown(env: PlanEnv, w) -> None:
    w(f"> **AUTHORIZED TESTING ONLY.** {AUTHORIZED_USE_NOTICE[len('AUTHORIZED TESTING ONLY. '):]}\n\n")
    w(f"> _{CERTIFY_NOTE}_\n\n")
    w("**Enumerate first:**\n\n")
    w("```bash\n")
    w(f"certipy find -u <attacker-user>@{env.dns_domain} -p '<attacker-password>' -dc-ip {env.dc_ip} -stdout -vulnerable\n")
    w("```\n\n")
    w("**Placeholders** (fill with the values you control):\n\n")
    for ph, desc in PLACEHOLDERS.items():
        w(f"- `{ph}` - {desc}\n")
    w("\n")


def _render_plan_markdown(plan: ExploitPlan, w) -> None:
    w(f"**Exploitation plan - {_KIND_LABEL.get(plan.kind, plan.kind.upper())}** - {plan.headline}\n\n")
    for pc in plan.preconditions:
        w(f"- _Needs:_ {pc}\n")
    ph = plan.placeholders
    if ph:
        w(f"- _Placeholders:_ {', '.join('`' + p + '`' for p in ph)}\n")
    if plan.preconditions or ph:
        w("\n")
    if plan.commands:
        w("```bash\n")
        for i, cmd in enumerate(plan.commands, 1):
            if cmd.tool == "manual":
                w(f"{cmd.text}\n")
                w(f"#    ^ {cmd.note}\n")
            else:
                w(f"# {i}. {cmd.note}\n")
                w(f"{cmd.text}\n")
        w("```\n\n")
    if plan.certify:
        w("Windows (Certify) alternative:\n\n")
        w("```text\n")
        for cmd in plan.certify:
            w(f"# {cmd.note}\n")
            w(f"{cmd.text}\n")
        w("```\n\n")
    for n in plan.notes:
        w(f"- _Note:_ {n}\n")
    w("\n")
