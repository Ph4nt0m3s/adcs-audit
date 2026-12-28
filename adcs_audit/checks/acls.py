"""
Access-control checks: ESC4 (template ACLs), ESC5 (other PKI object ACLs),
ESC7 (CA role holders), ESC13 (issuance-policy group link).
"""

from __future__ import annotations

from typing import List, Optional

from .. import refs
from ..collectors import CertAuthority, IssuancePolicy, PkiObject, Template
from ..constants import GROUP_TYPE_UNIVERSAL, CertificateAuthorityRights
from ..ldap_client import LdapClient
from ..model import AuditContext, Family, Finding, Severity
from ..rights import dangerous_writers, enrollable_summary, is_broad_lowpriv


def _nonadmin_writers(sd, ldap: LdapClient):
    """Yield (name, sid, rights) for non-tier-zero principals holding a dangerous write.

    Tier-zero principals (built-in admins, DAs/EAs, domain controllers' own machine
    accounts) are excluded so only *delegated* writes - the attacker-reachable ones -
    are reported."""
    out = []
    for sid, rights in dangerous_writers(sd).items():
        if ldap.is_tier_zero(sid):
            continue
        out.append((ldap.name_for_sid(sid), sid, rights))
    return out


# ---------------------------------------------------------------------------
# ESC4 - write access over a template object
# ---------------------------------------------------------------------------


def run_esc4(templates: List[Template], ctx: AuditContext, ldap: LdapClient, auditor_sids) -> List[Finding]:
    findings = []
    for t in templates:
        if t.sd is None:
            continue
        writers = _nonadmin_writers(t.sd, ldap)
        owner_nonadmin = not ldap.is_tier_zero(t.sd.owner)
        if not writers and not owner_nonadmin:
            continue

        principals = sorted({w[0] for w in writers})
        evidence = {
            "template_dn": t.dn,
            "owner": ldap.name_for_sid(t.sd.owner),
            "owner_is_nonadmin": owner_nonadmin,
            "dangerous_write_aces": {name: rights for name, _, rights in writers},
            "reachable_by_auditor": any(w[1] in auditor_sids for w in writers) or t.sd.owner in auditor_sids,
        }
        if owner_nonadmin and ldap.name_for_sid(t.sd.owner) not in principals:
            principals.append(ldap.name_for_sid(t.sd.owner))

        findings.append(
            Finding(
                esc_id="ESC4",
                family=Family.ACCESS_CONTROL,
                title="Dangerous write access on a certificate template",
                object_name=t.name,
                object_dn=t.dn,
                summary="A non-administrative principal can rewrite the template (e.g. into an ESC1 template).",
                base_severity=Severity.CRITICAL,
                severity=Severity.CRITICAL,
                evidence=evidence,
                principals=principals,
                remediation=(
                    "Remove WriteDacl/WriteOwner/GenericWrite/GenericAll and non-admin ownership from the template. "
                    "Only a dedicated PKI administration group should have write. Authenticated Users / Domain Users "
                    "with any write on a template is always a finding."
                ),
                detection_events=[
                    "5136 modifications to nTSecurityDescriptor / msPKI-Certificate-Name-Flag / msPKI-Enrollment-Flag",
                    "whenChanged on the template jumping twice within a minute (rewrite + restore)",
                ],
                references=refs.BASE,
                grading_note="Becomes ESC1 once the template is rewritten; the requester then owns the SID, so strong binding does not help.",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# ESC5 - write access over the other PKI objects
# ---------------------------------------------------------------------------


def run_esc5(objects: List[PkiObject], ctx: AuditContext, ldap: LdapClient, auditor_sids) -> List[Finding]:
    findings = []
    for obj in objects:
        if obj.sd is None:
            continue
        writers = _nonadmin_writers(obj.sd, ldap)
        owner_nonadmin = not ldap.is_tier_zero(obj.sd.owner)
        if not writers and not owner_nonadmin:
            continue

        principals = sorted({w[0] for w in writers})
        if owner_nonadmin:
            principals.append(ldap.name_for_sid(obj.sd.owner))
        is_ntauth = "NTAuthCertificates" in obj.name
        findings.append(
            Finding(
                esc_id="ESC5",
                family=Family.ACCESS_CONTROL,
                title=f"Dangerous write access on PKI object: {obj.name}",
                object_name=obj.name,
                object_dn=obj.dn,
                summary=(
                    "A non-administrative principal can write a forest-trusted PKI object"
                    + (" (NTAuthCertificates - one-step forest takeover)." if is_ntauth else ".")
                ),
                base_severity=Severity.CRITICAL,
                severity=Severity.CRITICAL,
                evidence={
                    "object_kind": obj.kind,
                    "owner": ldap.name_for_sid(obj.sd.owner),
                    "owner_is_nonadmin": owner_nonadmin,
                    "dangerous_write_aces": {name: rights for name, _, rights in writers},
                },
                principals=sorted(set(principals)),
                remediation=(
                    "Treat the entire Public Key Services container as tier zero. Remove delegated writes and "
                    "alert on any modification, especially to NTAuthCertificates."
                ),
                detection_events=["5136 modifications to configuration-partition PKI objects that almost never change"],
                references=refs.BASE + [refs.ESC5_SPECTEROPS],
                grading_note="Writing a rogue CA into NTAuthCertificates makes the forest trust attacker-issued certificates; binding is irrelevant.",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# ESC7 - dangerous rights on the CA
# ---------------------------------------------------------------------------


def run_esc7(cas: List[CertAuthority], ctx: AuditContext, ldap: LdapClient, auditor_sids) -> List[Finding]:
    findings = []
    for ca in cas:
        if ca.security is None:
            continue
        holders = {}
        for sid, ace in ca.security.aces.items():
            if ldap.is_tier_zero(sid):
                continue
            roles = []
            if ace.rights & CertificateAuthorityRights.MANAGE_CA:
                roles.append("ManageCA")
            if ace.rights & CertificateAuthorityRights.MANAGE_CERTIFICATES:
                roles.append("ManageCertificates")
            if roles:
                holders[ldap.name_for_sid(sid)] = roles
        if not holders:
            continue
        findings.append(
            Finding(
                esc_id="ESC7",
                family=Family.ACCESS_CONTROL,
                title="Non-administrative CA role holder (ManageCA / ManageCertificates)",
                object_name=ca.name,
                object_dn=ca.dn,
                summary="A low-privileged principal holds a CA administrative role and can drive issuance of arbitrary certificates.",
                base_severity=Severity.CRITICAL,
                severity=Severity.CRITICAL,
                evidence={"ca_dns": ca.dns_host_name, "role_holders": holders},
                principals=sorted(holders.keys()),
                remediation="ManageCA and ManageCertificates belong only to a tiny named PKI administration group. Treat the CA as tier zero.",
                detection_events=[
                    "4885/4890 CA role and configuration changes",
                    "A request denied then issued (the SubCA officer chain)",
                ],
                references=refs.BASE,
                grading_note="Nothing is forged: a mis-granted CA role issues a genuine certificate to the victim SID, so strong binding does not help.",
            )
        )
    return findings


# ---------------------------------------------------------------------------
# ESC13 - issuance-policy group link
# ---------------------------------------------------------------------------


def run_esc13(
    policies: List[IssuancePolicy],
    templates: List[Template],
    ctx: AuditContext,
    ldap: LdapClient,
    auditor_sids,
) -> List[Finding]:
    findings = []
    for pol in policies:
        if not pol.linked_group_dn:
            continue

        group = ldap.get_object(
            pol.linked_group_dn,
            attributes=["objectSid", "groupType", "member", "sAMAccountName"],
        )
        group_sid = None
        group_type = 0
        member_count = None
        group_name = pol.linked_group_dn
        if group is not None:
            a = group["attributes"]
            group_sid = a.get("objectSid")
            group_type = int(a.get("groupType") or 0) & 0xFFFFFFFF
            members = a.get("member") or []
            if isinstance(members, str):
                members = [members]
            member_count = len(members)
            group_name = a.get("sAMAccountName") or pol.linked_group_dn

        privileged = ldap.group_is_privileged(group_sid or "", pol.linked_group_dn) if group_sid else False
        is_universal = bool(group_type & GROUP_TYPE_UNIVERSAL)

        # Which enrollable client-auth templates carry this issuance policy.
        linked_templates = []
        reachable = False
        principals = set()
        for t in templates:
            if pol.linked_group_dn in t.linked_groups and t.enabled and t.client_authentication:
                auditor_can, lowpriv_can, enrolling = enrollable_summary(t.sd, auditor_sids)
                if auditor_can or lowpriv_can:
                    reachable = True
                    linked_templates.append(t.name)
                    for s in enrolling:
                        if is_broad_lowpriv(s) or s in auditor_sids:
                            principals.add(ldap.name_for_sid(s))

        evidence = {
            "issuance_policy_oid": pol.template_oid,
            "issuance_policy_name": pol.display_name or pol.name,
            "linked_group": group_name,
            "linked_group_sid": group_sid,
            "linked_group_dn": pol.linked_group_dn,
            "linked_group_is_privileged": privileged,
            "linked_group_is_universal": is_universal,
            "linked_group_direct_members": member_count,
            "enrollable_templates": linked_templates,
        }

        if privileged and reachable:
            sev = Severity.CRITICAL
            summary = f"Issuance policy links a client-auth template to privileged group {group_name!r}; enrolling grants that group's rights."
        elif privileged:
            sev = Severity.HIGH
            summary = f"Issuance policy is linked to privileged group {group_name!r} (no enrollable client-auth template reached, but review)."
        else:
            sev = Severity.INFO
            summary = f"Issuance policy is linked to group {group_name!r} (not detected as privileged)."

        findings.append(
            Finding(
                esc_id="ESC13",
                family=Family.ACCESS_CONTROL,
                title="Issuance policy linked to a security group (msDS-OIDToGroupLink)",
                object_name=pol.display_name or pol.name,
                object_dn=pol.dn,
                summary=summary,
                base_severity=Severity.CRITICAL if privileged else Severity.INFO,
                severity=sev,
                evidence=evidence,
                principals=sorted(principals),
                remediation=(
                    "Never link an issuance policy OID to a privileged group. Clear msDS-OIDToGroupLink, lock down write "
                    "access to the OID container, and restrict enrollment on any template carrying a linked issuance policy."
                ),
                detection_events=[
                    "5136 writes to msDS-OIDToGroupLink or to the OID container",
                    "A normal 4887/4768 - the escalation is invisible in the logon, so configuration review is the only reliable catch",
                ],
                references=refs.BASE,
                remarks=["The KDC honors the link only for a universal group with no direct members, which is exactly why these are easy to miss."],
                grading_note="Unaffected by strong binding: it escalates the attacker's own, honestly mapped identity.",
            )
        )
    return findings
