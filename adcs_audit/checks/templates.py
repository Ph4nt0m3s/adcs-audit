"""
Template-contents checks: ESC1, ESC2, ESC3, ESC9, ESC15, ESC17.

Each is a property of one template object (flags, EKU, subject source, schema
version) plus "can a low-privileged principal enroll without an approval gate".
"""

from __future__ import annotations

from typing import List

from .. import refs
from ..collectors import Template
from ..grading import grade_weak_mapping
from ..ldap_client import LdapClient
from ..model import AuditContext, Family, Finding, Severity
from ..rights import enrollable_summary


def _principal_names(ldap: LdapClient, sids, auditor_sids) -> List[str]:
    """Human-readable names for the interesting enrollers (broad/low-priv or auditor)."""
    from ..rights import is_broad_lowpriv

    names = []
    for sid in sids:
        if is_broad_lowpriv(sid) or sid in auditor_sids:
            names.append(ldap.name_for_sid(sid))
    return sorted(set(names)) or [ldap.name_for_sid(s) for s in sids]


def _base_evidence(t: Template) -> dict:
    return {
        "template_dn": t.dn,
        "schema_version": t.schema_version,
        "enrollee_supplies_subject": t.enrollee_supplies_subject,
        "extended_key_usage": t.eku_names or ["(none)"],
        "msPKI-Certificate-Name-Flag": t.name_flag_list() or ["(none)"],
        "msPKI-Enrollment-Flag": t.enrollment_flag_list() or ["(none)"],
        "requires_manager_approval": t.requires_manager_approval,
        "authorized_signatures_required": t.ra_signatures,
        "issued_by_cas": t.cas,
    }


def run(templates: List[Template], ctx: AuditContext, ldap: LdapClient, auditor_sids) -> List[Finding]:
    findings: List[Finding] = []

    for t in templates:
        if not t.enabled:
            continue
        auditor_can, lowpriv_can, enrolling = enrollable_summary(t.sd, auditor_sids)
        reachable = auditor_can or lowpriv_can
        principals = _principal_names(ldap, enrolling, auditor_sids)
        ev = _base_evidence(t)

        if reachable and not t.requires_approval:
            # ESC1 -------------------------------------------------------
            if t.enrollee_supplies_subject and t.client_authentication:
                findings.append(
                    Finding(
                        esc_id="ESC1",
                        family=Family.TEMPLATE,
                        title="Enrollee supplies subject on a client-authentication template",
                        object_name=t.name,
                        object_dn=t.dn,
                        summary="Requester chooses the SAN and the template issues a logon certificate.",
                        base_severity=Severity.CRITICAL,
                        severity=Severity.CRITICAL,
                        evidence=ev,
                        principals=principals,
                        remediation=(
                            "Set the subject to 'Build from this Active Directory information' so the "
                            "directory fills the SAN. If enrollee-supplied subjects are genuinely required, "
                            "require manager approval or an authorized signature, and restrict Enroll to a "
                            "dedicated group (never Domain Users / Authenticated Users)."
                        ),
                        detection_events=[
                            "CA 4886/4887 where the Requester differs from the identity (UPN/SID) in the certificate SAN",
                            "DC 4768 (PKINIT TGT) for the impersonated account",
                        ],
                        references=refs.BASE,
                        grading_note="Not mitigated by strong binding: the requester owns both the SAN SID URL locator and the validator.",
                    )
                )

            # ESC2 -------------------------------------------------------
            if t.any_purpose:
                findings.append(
                    Finding(
                        esc_id="ESC2",
                        family=Family.TEMPLATE,
                        title="Any-purpose (or empty EKU) template",
                        object_name=t.name,
                        object_dn=t.dn,
                        summary="Unrestricted EKU: the certificate is both a logon and an enrollment-agent certificate.",
                        base_severity=Severity.CRITICAL,
                        severity=Severity.CRITICAL,
                        evidence=ev,
                        principals=principals,
                        remediation="Never use the Any Purpose EKU and never leave the EKU list empty. List exactly the EKUs the use case needs.",
                        detection_events=["CA 4887 issuing an any-purpose certificate to a low-privileged requester"],
                        references=refs.BASE,
                        grading_note="Any Purpose implies the enrollment-agent capability; the on-behalf-of request yields a genuine validator, so strong binding does not help.",
                    )
                )

            # ESC3 (agent certificate source) ---------------------------
            if t.enrollment_agent:
                findings.append(
                    Finding(
                        esc_id="ESC3",
                        family=Family.TEMPLATE,
                        title="Enrollment-agent template",
                        object_name=t.name,
                        object_dn=t.dn,
                        summary="Template issues a Certificate Request Agent certificate enrollable by low-privileged users.",
                        base_severity=Severity.CRITICAL,
                        severity=Severity.CRITICAL,
                        evidence=ev,
                        principals=principals,
                        remediation=(
                            "Restrict enrollment on any Certificate Request Agent template to a small dedicated group. "
                            "On target templates, use issuance requirements to require a specific agent application policy "
                            "and retire schema v1 logon templates."
                        ),
                        detection_events=[
                            "CA 4887 pair: agent certificate issued, then a victim certificate whose request was signed by an enrollment agent",
                            "CA 4898 when a template with issuance policies loads",
                        ],
                        references=refs.BASE,
                        remarks=["Target a UPN-bearing privileged account; the UPN-less built-in Administrator fails (no locator for the on-behalf-of flow)."],
                        grading_note="On-behalf-of produces a genuine SID validator, so strong binding does not stop it.",
                    )
                )

            # ESC9 (no security extension) ------------------------------
            if t.no_security_extension and t.client_authentication:
                sev, note = grade_weak_mapping(
                    ctx.enforcement, Severity.CRITICAL, esc6_combo=ctx.esc6_present
                )
                findings.append(
                    Finding(
                        esc_id="ESC9",
                        family=Family.TEMPLATE,
                        title="Template suppresses the SID security extension",
                        object_name=t.name,
                        object_dn=t.dn,
                        summary="CT_FLAG_NO_SECURITY_EXTENSION on a client-logon template removes the strong-binding validator.",
                        base_severity=Severity.CRITICAL,
                        severity=sev,
                        enforcement_dependent=True,
                        grading_note=note,
                        evidence=dict(ev, no_security_extension=True, esc6_present_on_ca=ctx.esc6_present),
                        principals=principals,
                        remediation=(
                            "Remove NoSecurityExtension unless a third party hard-requires it, and set "
                            "StrongCertificateBindingEnforcement = 2 on every DC so the weak fallback cannot be used."
                        ),
                        detection_events=[
                            "CA 4887 with the no-extension template",
                            "Two 5136 userPrincipalName flips seconds apart (UPN variant)",
                        ],
                        references=refs.BASE + [refs.KB5014754],
                    )
                )

            # ESC15 (CVE-2024-49019) ------------------------------------
            if t.enrollee_supplies_subject and t.schema_version == 1:
                findings.append(
                    Finding(
                        esc_id="ESC15",
                        family=Family.TEMPLATE,
                        title="Schema v1 enrollee-supplies-subject template (EKUwu candidate)",
                        object_name=t.name,
                        object_dn=t.dn,
                        summary="A schema v1 ESS template can have attacker-chosen application policies injected on an unpatched CA.",
                        base_severity=Severity.HIGH,
                        severity=Severity.MEDIUM,
                        evidence=dict(ev, cve="CVE-2024-49019"),
                        principals=principals,
                        remediation=(
                            "Patch the CA (CVE-2024-49019, Nov 2024). Then restrict enrollment on v1 ESS templates "
                            "and migrate to v2 templates."
                        ),
                        detection_events=["CA 4887 issuing a v1 template certificate carrying unexpected application policies"],
                        references=refs.BASE + [refs.CVE_2024_49019],
                        remarks=[
                            "Patch-level finding first. A CA patched Nov 2024+ strips the injected application policies, so this is dead there. "
                            "This tool reads only the template shape, not the CA patch level - verify the CA is current."
                        ],
                        grading_note="Graded MEDIUM because exploitability depends on the CA being unpatched, which cannot be read remotely.",
                    )
                )

            # ESC17 (server auth ESS) -----------------------------------
            if t.enrollee_supplies_subject and t.server_authentication and not t.client_authentication:
                findings.append(
                    Finding(
                        esc_id="ESC17",
                        family=Family.TEMPLATE,
                        title="Enrollee supplies subject on a server-authentication template",
                        object_name=t.name,
                        object_dn=t.dn,
                        summary="Requester chooses the SAN/DNS on a Server Authentication template and can mint a trusted server identity.",
                        base_severity=Severity.HIGH,
                        severity=Severity.HIGH,
                        evidence=ev,
                        principals=principals,
                        remediation=(
                            "Build the subject from the directory, or gate with approval and restrict enrollment. "
                            "Be especially wary of Domain Computers on server-authentication templates."
                        ),
                        detection_events=["CA 4887 issuing a server-auth certificate to a user for a host name that is not theirs"],
                        references=refs.BASE + [refs.ESC17_WIKI],
                        remarks=["Produces a trusted server identity, not a logon; impact depends on a service worth impersonating (e.g. WSUS)."],
                        grading_note="Server-authentication path; strong binding is not relevant. Impact depends on a service to impersonate.",
                    )
                )

        # ESC2/ESC3 target-template remark (informational, not a vuln by itself)
        if reachable and t.client_authentication and t.schema_version == 1:
            findings.append(
                Finding(
                    esc_id="ESC2/3-TARGET",
                    family=Family.TEMPLATE,
                    title="Usable as an ESC2/ESC3 target template",
                    object_name=t.name,
                    object_dn=t.dn,
                    summary="Schema v1 client-authentication template an enrollment agent can request on behalf of others.",
                    base_severity=Severity.INFO,
                    severity=Severity.INFO,
                    evidence=dict(ev),
                    principals=principals,
                    remediation="Retire schema v1 logon templates; require a specific agent application policy on issuance.",
                    references=refs.BASE,
                    remarks=["Not a vulnerability by itself - it is the destination an ESC2/ESC3 agent certificate enrolls against."],
                )
            )

    return findings
