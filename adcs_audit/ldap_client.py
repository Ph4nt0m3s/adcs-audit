"""
LDAP access for adcs-audit.

A thin, read-only wrapper over ldap3 that:
  * binds with a cross-platform strategy (SIMPLE/LDAPS first, then NTLM, then
    Kerberos/integrated) so one code path works from a Linux box or a domain-joined
    Windows host,
  * exposes the configuration naming context and the PKI containers, and
  * resolves SIDs to friendly names and expands the auditing principal's group
    membership (nested) for "can this low-priv principal reach it?" questions.

Nothing here ever writes to the directory.
"""

from __future__ import annotations

import logging
import ssl
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

import ldap3
from ldap3 import ALL, ALL_ATTRIBUTES, BASE, SUBTREE, Connection, Server, Tls
from ldap3.protocol.microsoft import security_descriptor_control

from .constants import WELLKNOWN_RIDS, WELLKNOWN_SIDS

log = logging.getLogger("adcs-audit")

# LDAP_MATCHING_RULE_IN_CHAIN - walks nested group membership server-side.
IN_CHAIN = "1.2.840.113556.1.4.1941"


@dataclass
class Credentials:
    """Authentication material. Exactly one of password/hashes/kerberos is normally
    used; empty means integrated (current Windows user)."""

    username: str = ""
    domain: str = ""
    password: Optional[str] = None
    nthash: Optional[str] = None
    lmhash: str = "aad3b435b51404eeaad3b435b51404ee"
    use_kerberos: bool = False
    aes_key: Optional[str] = None

    @property
    def upn(self) -> str:
        return f"{self.username}@{self.domain}" if self.domain else self.username

    @property
    def down_level(self) -> str:
        return f"{self.domain}\\{self.username}" if self.domain else self.username


class LdapError(Exception):
    pass


class LdapClient:
    def __init__(
        self,
        dc_ip: str,
        creds: Credentials,
        dc_host: Optional[str] = None,
        scheme: str = "auto",
        timeout: int = 10,
    ):
        self.dc_ip = dc_ip
        self.dc_host = dc_host
        self.creds = creds
        self.scheme = scheme
        self.timeout = timeout

        self.conn: Optional[Connection] = None
        self.server: Optional[Server] = None
        self.configuration_nc: str = ""
        self.default_nc: str = ""
        self.domain: str = creds.domain

        self._sid_cache: Dict[str, dict] = {}
        self._tier_zero_cache: Dict[str, bool] = {}
        self._domain_sid: Optional[str] = None
        self._auditor_sids: Optional[Set[str]] = None

    # -- connection ---------------------------------------------------------

    def _tls(self) -> Tls:
        return Tls(validate=ssl.CERT_NONE, version=ssl.PROTOCOL_TLS_CLIENT, ciphers="ALL:@SECLEVEL=0")

    def _server(self, use_ssl: bool) -> Server:
        return Server(
            self.dc_ip,
            use_ssl=use_ssl,
            port=636 if use_ssl else 389,
            get_info=ALL,
            tls=self._tls() if use_ssl else None,
            connect_timeout=self.timeout,
        )

    def _attempts(self):
        """Yield (label, build-connection-callable) pairs in priority order.

        Password -> SIMPLE over LDAPS is first: it survives LDAP signing and channel-
        binding enforcement on a hardened DC and works as a plain user. NTLM and
        Kerberos follow for hash / ticket / integrated auth.
        """
        c = self.creds
        want = self.scheme

        def simple_ldaps():
            return Connection(
                self._server(True), user=c.upn, password=c.password,
                authentication=ldap3.SIMPLE, auto_bind=False, raise_exceptions=False,
                receive_timeout=self.timeout,
            )

        def ntlm(use_ssl):
            pwd = c.password if c.password is not None else f"{c.lmhash}:{c.nthash}"
            return Connection(
                self._server(use_ssl), user=c.down_level, password=pwd,
                authentication=ldap3.NTLM, auto_bind=False, raise_exceptions=False,
                receive_timeout=self.timeout,
            )

        def sasl_kerberos(use_ssl):
            return Connection(
                self._server(use_ssl), authentication=ldap3.SASL,
                sasl_mechanism=ldap3.KERBEROS, auto_bind=False, raise_exceptions=False,
                receive_timeout=self.timeout,
            )

        if c.use_kerberos:
            if want in ("auto", "ldaps"):
                yield "Kerberos/LDAPS", lambda: sasl_kerberos(True)
            yield "Kerberos/LDAP", lambda: sasl_kerberos(False)
            return

        has_password = c.password is not None and c.password != ""
        if has_password and want in ("auto", "ldaps"):
            yield "SIMPLE/LDAPS", simple_ldaps
        if want in ("auto", "ldaps"):
            yield "NTLM/LDAPS", lambda: ntlm(True)
        if want in ("auto", "ldap"):
            yield "NTLM/LDAP", lambda: ntlm(False)
        if not has_password and c.nthash is None:
            # No explicit creds: integrated (current user) via SASL Kerberos.
            yield "Integrated-Kerberos/LDAPS", lambda: sasl_kerberos(True)

    def connect(self) -> None:
        errors = []
        for label, build in self._attempts():
            try:
                conn = build()
                if conn.bind():
                    self.conn = conn
                    self.server = conn.server
                    log.info("LDAP bound via %s", label)
                    self._load_naming_contexts()
                    return
                errors.append(f"{label}: {conn.result.get('description')}: {conn.result.get('message')}")
            except Exception as exc:  # noqa: BLE001 - we try the next method
                errors.append(f"{label}: {exc}")
            log.debug("LDAP attempt failed (%s)", label)
        raise LdapError("All LDAP bind attempts failed:\n  " + "\n  ".join(errors))

    def _load_naming_contexts(self) -> None:
        info = self.server.info
        self.configuration_nc = info.other["configurationNamingContext"][0]
        self.default_nc = info.other["defaultNamingContext"][0]
        try:
            self.domain = info.other["ldapServiceName"][0].split("@")[-1]
        except Exception:  # noqa: BLE001
            self.domain = self.creds.domain
        log.debug("configurationNamingContext=%s", self.configuration_nc)

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.unbind()
            except Exception:  # noqa: BLE001
                pass

    @property
    def pki_services_dn(self) -> str:
        return f"CN=Public Key Services,CN=Services,{self.configuration_nc}"

    def get_object(self, dn: str, attributes, want_sd: bool = False) -> Optional[dict]:
        """Fetch one object by DN (BASE scope). None if absent or unreadable."""
        res = self.search(dn, "(objectClass=*)", attributes=attributes, want_sd=want_sd, scope=BASE)
        return res[0] if res else None

    # -- search -------------------------------------------------------------

    def search(
        self,
        base: str,
        ldap_filter: str,
        attributes=ALL_ATTRIBUTES,
        want_sd: bool = False,
        scope=SUBTREE,
    ) -> List[dict]:
        """Paged search. Returns a list of {'dn', 'attributes', 'raw'} dicts.

        When want_sd is set we request OWNER+GROUP+DACL of the security descriptor via
        the SD control (sdflags=0x5) so a non-admin can still read the DACL."""
        controls = security_descriptor_control(sdflags=0x05) if want_sd else None
        results: List[dict] = []
        try:
            gen = self.conn.extend.standard.paged_search(
                search_base=base,
                search_filter=ldap_filter,
                search_scope=scope,
                attributes=attributes,
                controls=controls,
                paged_size=200,
                generator=True,
            )
            for entry in gen:
                if entry.get("type") != "searchResEntry":
                    continue
                results.append(
                    {
                        "dn": entry["dn"],
                        "attributes": entry.get("attributes", {}),
                        "raw": entry.get("raw_attributes", {}),
                    }
                )
        except Exception as exc:  # noqa: BLE001
            log.warning("LDAP search failed under %s (%s): %s", base, ldap_filter, exc)
        return results

    # -- SID helpers --------------------------------------------------------

    @property
    def domain_sid(self) -> Optional[str]:
        if self._domain_sid is not None:
            return self._domain_sid
        res = self.search(self.default_nc, "(objectClass=domain)", attributes=["objectSid"])
        if res:
            self._domain_sid = res[0]["attributes"].get("objectSid")
        return self._domain_sid

    def name_for_sid(self, sid: str) -> str:
        return self.lookup_sid(sid).get("name", sid)

    def lookup_sid(self, sid: str) -> dict:
        """Resolve a SID to {'name', 'sid', 'type', 'dn'}. Falls back to well-known
        tables and finally to the raw SID string."""
        if sid in self._sid_cache:
            return self._sid_cache[sid]

        dom = (self.domain or "").upper()
        if sid in WELLKNOWN_SIDS:
            entry = {"name": WELLKNOWN_SIDS[sid], "sid": sid, "type": "WellKnown", "dn": None}
            self._sid_cache[sid] = entry
            return entry
        rid = sid.rsplit("-", 1)[-1]
        if sid.startswith("S-1-5-21-") and rid in WELLKNOWN_RIDS:
            entry = {"name": f"{dom}\\{WELLKNOWN_RIDS[rid]}", "sid": sid, "type": "WellKnown", "dn": None}
            self._sid_cache[sid] = entry
            return entry

        res = self.search(
            self.default_nc,
            f"(objectSid={sid})",
            attributes=["sAMAccountName", "name", "objectClass", "distinguishedName"],
        )
        if res:
            a = res[0]["attributes"]
            sam = a.get("sAMAccountName") or a.get("name")
            oc = a.get("objectClass") or []
            typ = "Group" if "group" in oc else ("Computer" if "computer" in oc else "User")
            entry = {"name": f"{dom}\\{sam}", "sid": sid, "type": typ, "dn": res[0]["dn"]}
        else:
            entry = {"name": sid, "sid": sid, "type": "Unknown", "dn": None}
        self._sid_cache[sid] = entry
        return entry

    def auditor_sids(self, explicit_sid: Optional[str] = None, explicit_dn: Optional[str] = None) -> Set[str]:
        """All SIDs that apply to the auditing principal, including nested groups and
        the implicit groups (Everyone / Authenticated Users / Users / Domain Users)."""
        if self._auditor_sids is not None:
            return self._auditor_sids

        sids: Set[str] = {"S-1-1-0", "S-1-5-11", "S-1-5-32-545"}
        user_dn = explicit_dn
        user = None
        if self.creds.username:
            res = self.search(
                self.default_nc,
                f"(sAMAccountName={self.creds.username})",
                attributes=["objectSid", "primaryGroupID", "distinguishedName"],
            )
            if not res and not self.creds.username.endswith("$"):
                res = self.search(
                    self.default_nc,
                    f"(sAMAccountName={self.creds.username}$)",
                    attributes=["objectSid", "primaryGroupID", "distinguishedName"],
                )
            if res:
                user = res[0]
                user_dn = user["dn"]

        own_sid = explicit_sid
        if user is not None:
            own_sid = user["attributes"].get("objectSid") or own_sid
            if self.domain_sid and user["attributes"].get("primaryGroupID") is not None:
                sids.add(f"{self.domain_sid}-{user['attributes']['primaryGroupID']}")
        if own_sid:
            sids.add(own_sid)
        if self.domain_sid:
            sids.add(f"{self.domain_sid}-513")  # Domain Users
            sids.add(f"{self.domain_sid}-515")  # Domain Computers

        if user_dn:
            groups = self.search(
                self.default_nc,
                f"(member:{IN_CHAIN}:={user_dn})",
                attributes=["objectSid"],
            )
            for g in groups:
                gs = g["attributes"].get("objectSid")
                if gs:
                    sids.add(gs)

        self._auditor_sids = sids
        return sids

    # userAccountControl SERVER_TRUST_ACCOUNT marks a domain controller computer.
    _UAC_SERVER_TRUST = 0x2000

    def is_tier_zero(self, sid: str) -> bool:
        """True for principals that are legitimately allowed to hold write/role rights
        over PKI objects: built-in/DA/EA SIDs, domain controllers (their own machine
        accounts manage the directory), and anything nested in a tier-zero group.

        Used so ESC4/ESC5/ESC7 report only *delegated* (attacker-reachable) rights and
        not the directory's own service principals (e.g. DC01$ writing the CA object)."""
        from .security import is_admin_sid

        if sid in self._tier_zero_cache:
            return self._tier_zero_cache[sid]
        result = is_admin_sid(sid)
        if not result and sid.startswith("S-1-5-21-"):
            res = self.search(
                self.default_nc,
                f"(objectSid={sid})",
                attributes=["primaryGroupID", "userAccountControl", "distinguishedName", "objectClass"],
            )
            if res:
                a = res[0]["attributes"]
                pgid = a.get("primaryGroupID")
                uac = int(a.get("userAccountControl") or 0)
                if pgid in (516, 521):  # Domain Controllers / Read-only DCs
                    result = True
                elif uac & self._UAC_SERVER_TRUST:
                    result = True
                elif res[0]["dn"]:
                    parents = self.search(
                        self.default_nc,
                        f"(member:{IN_CHAIN}:={res[0]['dn']})",
                        attributes=["objectSid"],
                    )
                    result = any(is_admin_sid(p["attributes"].get("objectSid", "")) for p in parents)
        self._tier_zero_cache[sid] = result
        return result

    def group_is_privileged(self, group_sid: str, group_dn: Optional[str]) -> bool:
        """True if the group's SID is itself an admin SID, or it is (nested) a member
        of a tier-zero group. Used for ESC13."""
        from .security import is_admin_sid

        if is_admin_sid(group_sid):
            return True
        if not group_dn:
            return False
        parents = self.search(
            self.default_nc,
            f"(member:{IN_CHAIN}:={group_dn})",
            attributes=["objectSid"],
        )
        return any(is_admin_sid(p["attributes"].get("objectSid", "")) for p in parents)
