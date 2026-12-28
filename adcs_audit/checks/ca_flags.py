"""
CA-configuration checks: ESC6, ESC11, ESC16 (from the CA registry, read over RRP)
and ESC8 (web-enrollment reachability, probed over HTTP/HTTPS).
"""

from __future__ import annotations

import socket
import ssl
import urllib.request
from typing import List, Optional

from .. import refs
from ..collectors import CertAuthority
from ..constants import (
    EDITF_ATTRIBUTESUBJECTALTNAME2,
    IF_ENFORCEENCRYPTICERTREQUEST,
    SID_SECURITY_EXTENSION_OID,
)
from ..grading import grade_weak_mapping
from ..model import AuditContext, Family, Finding, Severity


def _issues(ca: CertAuthority) -> bool:
    # request_disposition & 0x100 == pending; otherwise the CA auto-issues.
    return ca.request_disposition is None or not (ca.request_disposition & 0x100)


def run_registry(cas: List[CertAuthority], ctx: AuditContext) -> List[Finding]:
    findings: List[Finding] = []
    for ca in cas:
        if ca.config_source != "read":
            continue  # could not read the CA registry; a collection note covers it
        will_issue = _issues(ca)

        # ESC6 ---------------------------------------------------------------
        if ca.edit_flags is not None and (ca.edit_flags & EDITF_ATTRIBUTESUBJECTALTNAME2) and will_issue:
            combo = bool(ctx.esc9_templates) or ctx.esc16_present
            weakened = ctx.enforcement.kdc_weakened
            if combo or weakened:
                sev = Severity.CRITICAL
                note = (
                    "Force multiplier that is LIVE here: combined with a no-security-extension template (ESC9) "
                    "or a CA-wide suppression (ESC16), the injected SAN SID URL stands as a strong locator even "
                    "under Full Enforcement."
                )
            else:
                sev = Severity.HIGH
                note = (
                    "Alone, this is mitigated under Full Enforcement (the genuine validator overrides the injected "
                    "SAN SID URL). It becomes critical the moment any ESC9 template or ESC16 exists on the CA. Remove it."
                )
            findings.append(
                Finding(
                    esc_id="ESC6",
                    family=Family.CA_CONFIG,
                    title="CA accepts a SAN from the request (EDITF_ATTRIBUTESUBJECTALTNAME2)",
                    object_name=ca.name,
                    object_dn=ca.dn,
                    summary="Any request may carry its own subject alternative name, regardless of the template.",
                    base_severity=Severity.HIGH,
                    severity=sev,
                    grading_note=note,
                    evidence={
                        "ca_dns": ca.dns_host_name,
                        "edit_flags": hex(ca.edit_flags),
                        "EDITF_ATTRIBUTESUBJECTALTNAME2": True,
                        "esc9_templates_present": ctx.esc9_templates,
                        "esc16_present": ctx.esc16_present,
                    },
                    remediation="certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 ; restart the CA. There is almost never a legitimate reason for it.",
                    detection_events=["CA 4887 issuances carrying attacker-supplied SAN attributes"],
                    references=refs.BASE,
                )
            )

        # ESC11 --------------------------------------------------------------
        if ca.interface_flags is not None and not (ca.interface_flags & IF_ENFORCEENCRYPTICERTREQUEST) and will_issue:
            findings.append(
                Finding(
                    esc_id="ESC11",
                    family=Family.CA_CONFIG,
                    title="RPC packet privacy not enforced for enrollment (ICPR)",
                    object_name=ca.name,
                    object_dn=ca.dn,
                    summary="IF_ENFORCEENCRYPTICERTREQUEST is not set: a coerced NTLM authentication can be relayed to the RPC enrollment interface.",
                    base_severity=Severity.HIGH,
                    severity=Severity.HIGH,
                    evidence={"ca_dns": ca.dns_host_name, "interface_flags": hex(ca.interface_flags)},
                    remediation="certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST ; restart the CA.",
                    detection_events=["RPC enrollments for a privileged account sourced from an unexpected host"],
                    references=refs.BASE,
                    grading_note="Unaffected by strong binding: the relayed certificate is genuine to the real coerced account.",
                )
            )

        # ESC16 --------------------------------------------------------------
        if ca.disable_extension_list and SID_SECURITY_EXTENSION_OID in ca.disable_extension_list and will_issue:
            sev, note = grade_weak_mapping(ctx.enforcement, Severity.CRITICAL, esc6_combo=ctx.esc6_present)
            findings.append(
                Finding(
                    esc_id="ESC16",
                    family=Family.CA_CONFIG,
                    title="CA suppresses the SID security extension for every certificate",
                    object_name=ca.name,
                    object_dn=ca.dn,
                    summary="The SID security extension OID is in DisableExtensionList, so every template on this CA behaves like ESC9.",
                    base_severity=Severity.CRITICAL,
                    severity=sev,
                    enforcement_dependent=True,
                    grading_note=note,
                    evidence={
                        "ca_dns": ca.dns_host_name,
                        "disable_extension_list": ca.disable_extension_list,
                        "esc6_present": ctx.esc6_present,
                    },
                    remediation="certutil -setreg policy\\DisableExtensionList -1.3.6.1.4.1.311.25.2 ; restart the CA; set StrongCertificateBindingEnforcement = 2 on DCs.",
                    detection_events=["Every certificate from the CA missing the SID extension; the registry value itself"],
                    references=refs.BASE + [refs.KB5014754],
                )
            )
    return findings


# ---------------------------------------------------------------------------
# ESC8 - web enrollment reachability
# ---------------------------------------------------------------------------


def _probe(url: str, timeout: int) -> Optional[int]:
    """Return the HTTP status for /certsrv/, or None if unreachable. 401 == enabled."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "adcs-audit"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:  # noqa: BLE001 - connection refused/timeout/etc
        return None


def run_web(cas: List[CertAuthority], ctx: AuditContext, dc_ip: str, timeout: int = 5) -> List[Finding]:
    findings = []
    for ca in cas:
        host = ca.dns_host_name or dc_ip
        try:
            ip = socket.gethostbyname(host)
        except Exception:  # noqa: BLE001
            ip = dc_ip
        http = _probe(f"http://{ip}/certsrv/", timeout)
        https = _probe(f"https://{ip}/certsrv/", timeout)
        ca.web_http = http == 401
        ca.web_https = https == 401

        if ca.web_http or ca.web_https:
            # EPA cannot be confirmed without an authenticated NTLM exchange; flag the
            # reachable surface and tell the operator to verify channel binding.
            sev = Severity.CRITICAL if ca.web_http else Severity.HIGH
            findings.append(
                Finding(
                    esc_id="ESC8",
                    family=Family.CA_CONFIG,
                    title="AD CS web enrollment endpoint reachable",
                    object_name=ca.name,
                    object_dn=ca.dn,
                    summary="HTTP(S) web enrollment is present and is an NTLM relay target unless Extended Protection for Authentication is enforced.",
                    base_severity=sev,
                    severity=sev,
                    evidence={
                        "ca_dns": ca.dns_host_name,
                        "probed_ip": ip,
                        "http_certsrv": "enabled" if ca.web_http else "not detected",
                        "https_certsrv": "enabled" if ca.web_https else "not detected",
                        "epa": "could not be verified remotely",
                    },
                    remediation=(
                        "Enforce EPA (channel binding) and HTTPS on the IIS sites hosting AD CS web services, and "
                        "disable web enrollment if unused. Windows Server 2025 ships EPA-required by default for new installs."
                    ),
                    detection_events=["CA 4886/4887 showing a privileged account enrolling from a relay host's context", "MS-EFSRPC / MS-RPRN coercion traffic"],
                    references=refs.BASE,
                    remarks=["EPA enforcement could not be confirmed by this read-only probe - verify channel binding on the IIS site."],
                    grading_note="Unaffected by strong binding: the relayed certificate is genuine to the real coerced account.",
                )
            )
        else:
            findings.append(
                Finding(
                    esc_id="ESC8",
                    family=Family.CA_CONFIG,
                    title="AD CS web enrollment not reachable",
                    object_name=ca.name,
                    object_dn=ca.dn,
                    summary="No /certsrv/ HTTP or HTTPS endpoint responded; the ESC8 relay surface does not appear to exist.",
                    base_severity=Severity.INFO,
                    severity=Severity.INFO,
                    evidence={"ca_dns": ca.dns_host_name, "probed_ip": ip, "http_certsrv": "not detected", "https_certsrv": "not detected"},
                    references=refs.BASE,
                    remarks=["A reachable surface may still exist behind a name/port this probe did not try - confirm manually if web enrollment is expected."],
                )
            )
    return findings
