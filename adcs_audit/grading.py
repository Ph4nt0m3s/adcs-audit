"""
Enforcement-aware severity grading.

This is the tool's differentiator. The research article's section 5 result, not the
raw template/flag, decides severity:

  * Paths where the requester owns the identity (or a CA role issues a genuine cert,
    or a real group link escalates a real identity) are a live domain compromise on
    ANY domain controller: ESC1/2/3/4/5/7/8/11/13. Enforcement does nothing for them.
  * The pure weak-mapping paths (classic ESC9/ESC16 by UPN, ESC10, weak ESC14) only
    work where someone weakened the DC. Under the Dec 2026 Full-Enforcement default
    they are mitigated -> informational, UNLESS a combination revives them (ESC9/ESC16
    together with ESC6 beat Full Enforcement because the validator is suppressed).

These helpers are pure functions so they can be unit-tested with no lab.
"""

from __future__ import annotations

from typing import Tuple

from .model import Enforcement, Severity


def grade_weak_mapping(
    enforcement: Enforcement,
    live_severity: Severity,
    *,
    esc6_combo: bool = False,
    privileged: bool = False,
) -> Tuple[Severity, str]:
    """Grade a weak-mapping (enforcement-dependent) path.

    Returns (severity, grading_note).

    live_severity is what the path rates when it is actually exploitable (e.g. CRITICAL
    for ESC9/ESC16, HIGH for weak ESC14). When mitigated it drops to INFO (LOW on a
    privileged target so it still surfaces for review).
    """
    if esc6_combo:
        return live_severity, (
            "LIVE under Full Enforcement: the CA accepts a SAN from the request (ESC6) and "
            "the security extension is suppressed, so the attacker-injected SAN SID URL stands "
            "as a strong locator with no validator to contradict it."
        )

    if enforcement.kdc_weakened:
        return live_severity, (
            f"LIVE: KDC StrongCertificateBindingEnforcement={enforcement.strong_binding_enforcement} "
            f"({enforcement.kdc_mode}) permits the weak (forgeable) mapping this path relies on."
        )

    note = (
        "Mitigated by the current Full-Enforcement posture; exploitable only if a domain "
        "controller is set to StrongCertificateBindingEnforcement = 1 (Compatibility) or 0 "
        "(Disabled), or if combined with ESC6."
    )
    if enforcement.source == "assumed":
        note += (
            " NOTE: enforcement could not be read with these credentials, so the Dec 2026 "
            "Full-Enforcement default is assumed. Confirm on every DC with: "
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc "
            "/v StrongCertificateBindingEnforcement"
        )
    return (Severity.LOW if privileged else Severity.INFO), note


def grade_schannel_mapping(enforcement: Enforcement, live_severity: Severity) -> Tuple[Severity, str]:
    """Grade ESC10. Independent of the KDC value: it depends on CertificateMappingMethods."""
    if enforcement.schannel_weak_upn:
        return live_severity, (
            f"LIVE: SCHANNEL\\CertificateMappingMethods={hex(enforcement.certificate_mapping_methods)} "
            "has the 0x4 (UPN) bit set, so Schannel maps client certificates by the forgeable UPN."
        )
    # Not emitted as a finding unless the 0x4 bit is set; this branch is defensive.
    return Severity.INFO, "Schannel uses the secure mapping pair (0x4 UPN bit not set)."
