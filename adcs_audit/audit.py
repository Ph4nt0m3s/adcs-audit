"""
Orchestration: connect, collect (read-only), read enforcement/CA config over RRP,
build the global context, then run every check and return the findings.
"""

from __future__ import annotations

import logging
import socket
from typing import List, Optional, Tuple

from .ca_config import RemoteRegistry
from .checks import acls, ca_flags, mapping, templates
from .collectors import (
    collect_cas,
    collect_issuance_policies,
    collect_mapped_accounts,
    collect_pki_objects,
    collect_templates,
    link_cas_templates,
    link_templates_policies,
)
from .constants import SID_SECURITY_EXTENSION_OID
from .ldap_client import Credentials, LdapClient
from .model import AuditContext, Enforcement, Finding

log = logging.getLogger("adcs-audit")


def _resolve(host: str, fallback: str) -> str:
    try:
        return socket.gethostbyname(host)
    except Exception:  # noqa: BLE001
        return fallback


class Auditor:
    def __init__(
        self,
        dc_ip: str,
        creds: Credentials,
        dc_host: Optional[str] = None,
        scheme: str = "auto",
        timeout: int = 10,
        do_rrp: bool = True,
        do_web: bool = True,
        explicit_sid: Optional[str] = None,
    ):
        self.dc_ip = dc_ip
        self.creds = creds
        self.dc_host = dc_host
        self.scheme = scheme
        self.timeout = timeout
        self.do_rrp = do_rrp
        self.do_web = do_web
        self.explicit_sid = explicit_sid
        self.ldap: Optional[LdapClient] = None

    # -- RRP helpers --------------------------------------------------------

    def _read_ca_config(self, cas, ctx: AuditContext) -> None:
        if not self.do_rrp:
            ctx.collection_notes.append("CA registry reads skipped (--no-rrp); ESC6/ESC11/ESC16/ESC7 not evaluated.")
            return
        for ca in cas:
            host = ca.dns_host_name or self.dc_host or self.dc_ip
            ip = _resolve(host, self.dc_ip)
            reg = RemoteRegistry(ip, host, self.creds, self.dc_ip, timeout=self.timeout)
            if not reg.connect():
                ctx.collection_notes.append(
                    f"Could not open remote registry on CA {ca.name!r} ({host}); ESC6/ESC11/ESC16/ESC7 could not be evaluated for it. "
                    "This is expected for a low-privileged user when the CertSvc AllowedPaths are not present - verify on the CA host."
                )
                continue
            cfg = reg.read_ca_config(ca.name)
            if cfg is None:
                ctx.collection_notes.append(f"CA {ca.name!r} registry key was not readable; ESC6/ESC11/ESC16/ESC7 not evaluated for it.")
            else:
                ca.edit_flags = cfg["edit_flags"]
                ca.interface_flags = cfg["interface_flags"]
                ca.disable_extension_list = cfg["disable_extension_list"]
                ca.request_disposition = cfg["request_disposition"]
                ca.security = cfg["security"]
                ca.config_source = "read"
            reg.close()

    def _read_enforcement(self, ctx: AuditContext) -> None:
        if not self.do_rrp:
            ctx.enforcement = Enforcement(source="assumed", notes=["RRP reads skipped (--no-rrp)."])
            return
        host = self.dc_host or self.dc_ip
        reg = RemoteRegistry(self.dc_ip, host, self.creds, self.dc_ip, timeout=self.timeout)
        if not reg.connect():
            ctx.enforcement = Enforcement(
                source="assumed",
                notes=[
                    "Remote registry on the DC was not reachable/authorized; the Kdc and SCHANNEL enforcement "
                    "values could not be read. Assuming the Dec 2026 Full-Enforcement default for grading."
                ],
            )
            return
        sbe, cmm, notes = reg.read_enforcement()
        reg.close()
        # If both values were unreadable (denied), treat as assumed; if we read at
        # least a definitive answer (value or confirmed-absent), treat as registry.
        read_something = not all("Could not read" in n for n in notes) or sbe is not None or cmm is not None
        ctx.enforcement = Enforcement(
            strong_binding_enforcement=sbe,
            certificate_mapping_methods=cmm,
            source="registry" if read_something else "assumed",
            notes=notes,
        )

    # -- main ---------------------------------------------------------------

    def run(self) -> Tuple[List[Finding], AuditContext]:
        ldap = LdapClient(self.dc_ip, self.creds, dc_host=self.dc_host, scheme=self.scheme, timeout=self.timeout)
        ldap.connect()
        self.ldap = ldap

        ctx = AuditContext(domain=ldap.domain, domain_sid=ldap.domain_sid)
        auditor_sids = ldap.auditor_sids(explicit_sid=self.explicit_sid)
        log.info("Auditing principal resolves to %d SIDs", len(auditor_sids))

        log.info("Collecting templates, CAs, issuance policies, PKI objects and mapped accounts")
        tmpls = collect_templates(ldap)
        cas = collect_cas(ldap)
        policies = collect_issuance_policies(ldap)
        accounts = collect_mapped_accounts(ldap)
        pki_objects = collect_pki_objects(ldap)
        link_cas_templates(cas, tmpls)
        link_templates_policies(tmpls, policies)
        log.info(
            "Found %d templates (%d enabled), %d CA(s), %d issuance policies, %d mapped accounts",
            len(tmpls), sum(1 for t in tmpls if t.enabled), len(cas), len(policies), len(accounts),
        )

        # RRP: enforcement + CA config (needed before grading the UPN paths).
        self._read_enforcement(ctx)
        self._read_ca_config(cas, ctx)

        # Global combination context.
        ctx.esc9_templates = [t.name for t in tmpls if t.enabled and t.no_security_extension and t.client_authentication]
        ctx.esc6_present = any(
            ca.config_source == "read" and ca.edit_flags is not None and (ca.edit_flags & 0x00040000)
            for ca in cas
        )
        ctx.esc16_present = any(
            ca.config_source == "read" and ca.disable_extension_list and SID_SECURITY_EXTENSION_OID in ca.disable_extension_list
            for ca in cas
        )

        findings: List[Finding] = []
        findings += templates.run(tmpls, ctx, ldap, auditor_sids)
        findings += acls.run_esc4(tmpls, ctx, ldap, auditor_sids)
        findings += acls.run_esc5(pki_objects, ctx, ldap, auditor_sids)
        findings += acls.run_esc7(cas, ctx, ldap, auditor_sids)
        findings += acls.run_esc13(policies, tmpls, ctx, ldap, auditor_sids)
        findings += ca_flags.run_registry(cas, ctx)
        if self.do_web:
            findings += ca_flags.run_web(cas, ctx, self.dc_ip, timeout=min(self.timeout, 6))
        findings += mapping.run_esc10(ctx)
        findings += mapping.run_esc14(accounts, ctx, ldap)
        findings += mapping.run_enforcement_baseline(ctx)
        findings += mapping.run_esc12_note()

        ldap.close()
        return findings, ctx
