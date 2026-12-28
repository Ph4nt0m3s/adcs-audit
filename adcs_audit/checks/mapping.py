"""
Mapping and enforcement checks: ESC10 (Schannel), ESC14 (explicit mappings),
the enforcement-baseline finding(s), and the ESC12 scope note.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .. import refs
from ..collectors import MappedAccount
from ..grading import grade_schannel_mapping, grade_weak_mapping
from ..ldap_client import LdapClient
from ..model import AuditContext, Family, Finding, Severity
from ..security import is_admin_sid

# altSecurityIdentities tag parser.
_TAG_RE = re.compile(r"<([A-Za-z0-9\-]+)>")

STRONG_EXPLANATION = "issuer+serial (<I>..<SR>), subject key identifier (<SKI>), or public-key SHA1 (<SHA1-PUKEY>)"


def classify_altsecid(value: str) -> str:
    """Return 'strong', 'weak', or 'other' for one altSecurityIdentities value."""
    if not value.upper().startswith("X509:"):
        return "other"
    tags = {t.upper() for t in _TAG_RE.findall(value)}
    if "SKI" in tags or "SHA1-PUKEY" in tags:
        return "strong"
    if "I" in tags and "SR" in tags:
        return "strong"
    if "RFC822" in tags:
        return "weak"
    if "S" in tags:  # subject-only, or issuer+subject
        return "weak"
    return "other"


def _is_privileged_account(acc: MappedAccount) -> bool:
    if acc.admin_count and int(acc.admin_count) == 1:
        return True
    if acc.sid and is_admin_sid(acc.sid):
        return True
    return False


# ---------------------------------------------------------------------------
# ESC14 - explicit mappings
# ---------------------------------------------------------------------------


def run_esc14(accounts: List[MappedAccount], ctx: AuditContext, ldap: LdapClient) -> List[Finding]:
    findings = []
    for acc in accounts:
        classified = [(v, classify_altsecid(v)) for v in acc.alt_security_identities]
        weak = [v for v, c in classified if c == "weak"]
        strong = [v for v, c in classified if c == "strong"]
        other = [v for v, c in classified if c == "other"]
        privileged = _is_privileged_account(acc)

        if weak:
            sev, note = grade_weak_mapping(ctx.enforcement, Severity.HIGH, privileged=privileged)
            findings.append(
                Finding(
                    esc_id="ESC14",
                    family=Family.MAPPING,
                    title="Weak explicit certificate mapping (altSecurityIdentities)",
                    object_name=acc.name,
                    object_dn=acc.dn,
                    summary="Account carries a weak altSecurityIdentities value (subject, issuer+subject, or email) that a forgeable certificate can satisfy.",
                    base_severity=Severity.HIGH,
                    severity=sev,
                    enforcement_dependent=True,
                    grading_note=note,
                    evidence={
                        "account_sid": acc.sid,
                        "privileged": privileged,
                        "weak_mappings": weak,
                        "strong_mappings": strong,
                        "unclassified_mappings": other,
                    },
                    principals=[acc.name],
                    remediation=f"Use only strong altSecurityIdentities formats: {STRONG_EXPLANATION}. Never map by subject common name or email alone.",
                    detection_events=[
                        "5136 write to a privileged account's altSecurityIdentities",
                        "A logon by a certificate whose issuer/subject does not match the account's usual certificates",
                    ],
                    references=refs.BASE + [refs.KB5014754],
                    remarks=[
                        "On a Full-Enforcement DC the weak map is refused like a forged UPN. The live variant on a hardened DC is "
                        "WRITE access to altSecurityIdentities (an attacker writing a STRONG map to a certificate they hold) - "
                        "audit who can write this attribute on privileged accounts.",
                    ],
                )
            )
        elif strong:
            findings.append(
                Finding(
                    esc_id="ESC14",
                    family=Family.MAPPING,
                    title="Explicit certificate mapping present (review)",
                    object_name=acc.name,
                    object_dn=acc.dn,
                    summary="Account uses a strong explicit mapping; confirm the mapped certificate and the write-access to this attribute are expected.",
                    base_severity=Severity.INFO,
                    severity=Severity.LOW if privileged else Severity.INFO,
                    evidence={"account_sid": acc.sid, "privileged": privileged, "strong_mappings": strong, "unclassified_mappings": other},
                    principals=[acc.name],
                    remediation="Confirm the mapping is intended and that only PKI/identity admins can write altSecurityIdentities on this account.",
                    references=refs.BASE,
                    remarks=["Strong mapping survives Full Enforcement by design; the residual risk is who may write the attribute."],
                )
            )
    return findings


# ---------------------------------------------------------------------------
# ESC10 - Schannel weak mapping
# ---------------------------------------------------------------------------


def run_esc10(ctx: AuditContext) -> List[Finding]:
    enf = ctx.enforcement
    if not enf.schannel_weak_upn:
        return []
    sev, note = grade_schannel_mapping(enf, Severity.HIGH)
    return [
        Finding(
            esc_id="ESC10",
            family=Family.MAPPING,
            title="Weak Schannel certificate mapping (CertificateMappingMethods 0x4)",
            object_name="DC SCHANNEL",
            summary="Schannel maps client certificates by the forgeable UPN; a rewritten victim UPN authenticates over TLS (e.g. LDAPS) as the target.",
            base_severity=Severity.HIGH,
            severity=sev,
            enforcement_dependent=True,
            grading_note=note,
            evidence={"certificate_mapping_methods": hex(enf.certificate_mapping_methods), "weak_upn_bit_0x4": True},
            remediation="Set CertificateMappingMethods = 0x18 on every Schannel server / DC. Never leave the 0x4 UPN bit set.",
            detection_events=["UPN-flip 5136 pairs seconds apart", "TLS client-certificate authentications to LDAPS"],
            references=refs.BASE + [refs.KB5014754],
        )
    ]


# ---------------------------------------------------------------------------
# Enforcement baseline
# ---------------------------------------------------------------------------


def run_enforcement_baseline(ctx: AuditContext) -> List[Finding]:
    enf = ctx.enforcement
    findings = []

    if enf.kdc_weakened:
        findings.append(
            Finding(
                esc_id="ENFORCEMENT",
                family=Family.ENFORCEMENT,
                title="KDC strong certificate binding is weakened",
                object_name="StrongCertificateBindingEnforcement",
                summary=f"StrongCertificateBindingEnforcement = {enf.strong_binding_enforcement} ({enf.kdc_mode}) reopens the entire UPN/weak-mapping attack family for the whole domain.",
                base_severity=Severity.HIGH,
                severity=Severity.HIGH,
                evidence=enf.to_dict(),
                remediation="Set StrongCertificateBindingEnforcement = 2 (Full Enforcement) on every domain controller after remediating any certificates that lack a strong mapping.",
                detection_events=["KDC events (System log, source Kdc) for weak/absent strong mappings"],
                references=refs.BASE + [refs.KB5014754],
                grading_note="A single weakened DC reopens ESC9/ESC10/weak-ESC14 across the domain.",
            )
        )

    if enf.source == "assumed":
        findings.append(
            Finding(
                esc_id="ENFORCEMENT",
                family=Family.ENFORCEMENT,
                title="Strong-binding enforcement could not be confirmed",
                object_name="Kdc / SCHANNEL registry",
                summary="The KDC and/or SCHANNEL enforcement values could not be read with these credentials. The Dec 2026 Full-Enforcement default is assumed for grading.",
                base_severity=Severity.INFO,
                severity=Severity.INFO,
                evidence=enf.to_dict(),
                remediation=(
                    "Confirm on every DC: reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc "
                    "/v StrongCertificateBindingEnforcement  and  reg query "
                    "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL /v CertificateMappingMethods. "
                    "Absent on a current build means hardened (Full Enforcement / 0x18)."
                ),
                references=refs.BASE + [refs.KB5014754],
                remarks=enf.notes,
            )
        )
    else:
        findings.append(
            Finding(
                esc_id="ENFORCEMENT",
                family=Family.ENFORCEMENT,
                title="Strong-binding enforcement posture",
                object_name="Kdc / SCHANNEL registry",
                summary=f"KDC mode: {enf.kdc_mode}; Schannel weak-UPN bit set: {enf.schannel_weak_upn}.",
                base_severity=Severity.INFO,
                severity=Severity.INFO,
                evidence=enf.to_dict(),
                references=refs.BASE + [refs.KB5014754],
                remarks=enf.notes,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# ESC12 - scope note
# ---------------------------------------------------------------------------


def run_esc12_note() -> List[Finding]:
    return [
        Finding(
            esc_id="ESC12",
            family=Family.CA_CONFIG,
            title="ESC12 (CA with YubiHSM) - out of scope",
            object_name="CA host",
            summary="ESC12 requires a local shell on a CA that stores its key in a YubiHSM plus an HSM software flaw; it is a host/HSM issue, not a directory misconfiguration.",
            base_severity=Severity.INFO,
            severity=Severity.INFO,
            remediation="Keep the CA host at tier zero, patch the HSM software, and prevent the initial local foothold.",
            references=refs.BASE,
            remarks=["Not remotely detectable by this tool; listed for completeness of the ESC1-ESC17 catalog."],
        )
    ]
