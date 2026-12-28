"""
Collectors: turn raw LDAP objects into typed domain objects the checks consume.

Each collector is read-only. Attribute quirks handled here:
  * msPKI-* flag integers are masked to unsigned 32-bit (Build-from-AD is stored as
    the signed value -2113929216 == 0x82000000),
  * EKUs / application policies are read from raw_attributes and OID-resolved,
  * nTSecurityDescriptor is taken as raw bytes for the security parser.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .constants import (
    CLIENT_LOGON_EKUS,
    OID_TO_STR_MAP,
    CertificateNameFlag,
    EnrollmentFlag,
    PrivateKeyFlag,
)
from .ldap_client import LdapClient
from .security import SecurityDescriptor, decode_flags


def _u32(value) -> int:
    if value is None:
        return 0
    try:
        return int(value) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return 0


def _raw_list(entry: dict, attr: str) -> List[str]:
    """Decode a possibly-multivalued attribute from raw_attributes into str list."""
    raw = entry.get("raw", {}).get(attr)
    if raw is None:
        raw = entry.get("attributes", {}).get(attr)
    if raw is None:
        return []
    if not isinstance(raw, list):
        raw = [raw]
    out = []
    for v in raw:
        if isinstance(v, bytes):
            try:
                out.append(v.decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001
                out.append(repr(v))
        else:
            out.append(str(v))
    return out


def _sd_bytes(entry: dict) -> Optional[bytes]:
    raw = entry.get("raw", {}).get("nTSecurityDescriptor")
    if isinstance(raw, list) and raw:
        raw = raw[0]
    if isinstance(raw, bytes):
        return raw
    return None


# ---------------------------------------------------------------------------
# Typed objects
# ---------------------------------------------------------------------------


@dataclass
class Template:
    name: str
    display_name: str
    dn: str
    schema_version: int
    name_flag: int
    enrollment_flag: int
    private_key_flag: int
    ra_signatures: int
    eku_oids: List[str]
    eku_names: List[str]
    application_policies: List[str]
    certificate_policies: List[str]  # msPKI-Certificate-Policy (issuance policy OIDs)
    sd: Optional[SecurityDescriptor]
    enabled: bool = False
    cas: List[str] = field(default_factory=list)
    linked_groups: List[str] = field(default_factory=list)  # DNs of groups via issuance OID

    # -- derived capability predicates (article section 4 definitions) --

    @property
    def enrollee_supplies_subject(self) -> bool:
        return bool(self.name_flag & CertificateNameFlag.ENROLLEE_SUPPLIES_SUBJECT)

    @property
    def any_purpose(self) -> bool:
        return "Any Purpose" in self.eku_names or len(self.eku_oids) == 0

    @property
    def client_authentication(self) -> bool:
        return self.any_purpose or any(e in CLIENT_LOGON_EKUS for e in self.eku_names)

    @property
    def server_authentication(self) -> bool:
        return self.any_purpose or "Server Authentication" in self.eku_names

    @property
    def enrollment_agent(self) -> bool:
        return self.any_purpose or "Certificate Request Agent" in self.eku_names

    @property
    def requires_manager_approval(self) -> bool:
        return bool(self.enrollment_flag & EnrollmentFlag.PEND_ALL_REQUESTS)

    @property
    def no_security_extension(self) -> bool:
        return bool(self.enrollment_flag & EnrollmentFlag.NO_SECURITY_EXTENSION)

    @property
    def requires_approval(self) -> bool:
        return self.requires_manager_approval or self.ra_signatures > 0

    def name_flag_list(self) -> List[str]:
        return decode_flags(CertificateNameFlag, self.name_flag)

    def enrollment_flag_list(self) -> List[str]:
        return decode_flags(EnrollmentFlag, self.enrollment_flag)

    def private_key_flag_list(self) -> List[str]:
        return decode_flags(PrivateKeyFlag, self.private_key_flag)


@dataclass
class CertAuthority:
    name: str
    dns_host_name: str
    dn: str
    templates: List[str]
    # Populated from RRP (ca_config); None means not read.
    edit_flags: Optional[int] = None
    interface_flags: Optional[int] = None
    disable_extension_list: Optional[List[str]] = None
    request_disposition: Optional[int] = None
    security: Optional[SecurityDescriptor] = None
    config_source: str = "not-read"
    web_http: Optional[bool] = None
    web_https: Optional[bool] = None
    web_https_epa: Optional[bool] = None


@dataclass
class IssuancePolicy:
    name: str
    display_name: str
    dn: str
    template_oid: Optional[str]
    linked_group_dn: Optional[str]
    sd: Optional[SecurityDescriptor]


@dataclass
class MappedAccount:
    name: str
    dn: str
    sid: Optional[str]
    alt_security_identities: List[str]
    admin_count: Optional[int]


@dataclass
class PkiObject:
    name: str
    dn: str
    kind: str
    sd: Optional[SecurityDescriptor]


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

TEMPLATE_ATTRS = [
    "cn", "name", "displayName", "msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag",
    "msPKI-Certificate-Name-Flag", "msPKI-Certificate-Policy", "msPKI-RA-Signature",
    "msPKI-Template-Schema-Version", "msPKI-RA-Application-Policies",
    "pKIExtendedKeyUsage", "nTSecurityDescriptor", "whenChanged",
]


def _parse_sd(entry: dict) -> Optional[SecurityDescriptor]:
    raw = _sd_bytes(entry)
    if raw is None:
        return None
    try:
        return SecurityDescriptor(raw)
    except Exception:  # noqa: BLE001
        return None


def collect_templates(ldap: LdapClient) -> List[Template]:
    base = f"CN=Certificate Templates,{ldap.pki_services_dn}"
    out: List[Template] = []
    for e in ldap.search(base, "(objectClass=pKICertificateTemplate)", attributes=TEMPLATE_ATTRS, want_sd=True):
        a = e["attributes"]
        eku_oids = _raw_list(e, "pKIExtendedKeyUsage")
        app_oids = _raw_list(e, "msPKI-RA-Application-Policies")
        pol_oids = _raw_list(e, "msPKI-Certificate-Policy")
        out.append(
            Template(
                name=a.get("name") or a.get("cn") or "",
                display_name=a.get("displayName") or "",
                dn=e["dn"],
                schema_version=int(a.get("msPKI-Template-Schema-Version") or 1),
                name_flag=_u32(a.get("msPKI-Certificate-Name-Flag")),
                enrollment_flag=_u32(a.get("msPKI-Enrollment-Flag")),
                private_key_flag=_u32(a.get("msPKI-Private-Key-Flag")),
                ra_signatures=int(a.get("msPKI-RA-Signature") or 0),
                eku_oids=eku_oids,
                eku_names=[OID_TO_STR_MAP.get(o, o) for o in eku_oids],
                application_policies=[OID_TO_STR_MAP.get(o, o) for o in app_oids],
                certificate_policies=pol_oids,
                sd=_parse_sd(e),
            )
        )
    return out


def collect_cas(ldap: LdapClient) -> List[CertAuthority]:
    base = f"CN=Enrollment Services,{ldap.pki_services_dn}"
    out: List[CertAuthority] = []
    for e in ldap.search(
        base,
        "(objectClass=pKIEnrollmentService)",
        attributes=["cn", "name", "dNSHostName", "certificateTemplates"],
    ):
        a = e["attributes"]
        templates = a.get("certificateTemplates") or []
        if isinstance(templates, str):
            templates = [templates]
        out.append(
            CertAuthority(
                name=a.get("name") or a.get("cn") or "",
                dns_host_name=a.get("dNSHostName") or "",
                dn=e["dn"],
                templates=list(templates),
            )
        )
    return out


def collect_issuance_policies(ldap: LdapClient) -> List[IssuancePolicy]:
    base = f"CN=OID,{ldap.pki_services_dn}"
    out: List[IssuancePolicy] = []
    for e in ldap.search(
        base,
        "(objectClass=msPKI-Enterprise-Oid)",
        attributes=["cn", "name", "displayName", "msDS-OIDToGroupLink", "msPKI-Cert-Template-OID", "nTSecurityDescriptor"],
        want_sd=True,
    ):
        a = e["attributes"]
        out.append(
            IssuancePolicy(
                name=a.get("name") or a.get("cn") or "",
                display_name=a.get("displayName") or "",
                dn=e["dn"],
                template_oid=a.get("msPKI-Cert-Template-OID"),
                linked_group_dn=a.get("msDS-OIDToGroupLink"),
                sd=_parse_sd(e),
            )
        )
    return out


def link_cas_templates(cas: List[CertAuthority], templates: List[Template]) -> None:
    by_name = {t.name: t for t in templates}
    for ca in cas:
        for tname in ca.templates:
            t = by_name.get(tname)
            if t is not None:
                t.enabled = True
                if ca.name not in t.cas:
                    t.cas.append(ca.name)


def link_templates_policies(templates: List[Template], policies: List[IssuancePolicy]) -> None:
    by_oid = {p.template_oid: p for p in policies if p.template_oid}
    for t in templates:
        for pol_oid in t.certificate_policies:
            p = by_oid.get(pol_oid)
            if p is not None and p.linked_group_dn:
                if p.linked_group_dn not in t.linked_groups:
                    t.linked_groups.append(p.linked_group_dn)


def collect_mapped_accounts(ldap: LdapClient) -> List[MappedAccount]:
    """Accounts that carry an explicit certificate mapping (ESC14)."""
    out: List[MappedAccount] = []
    for e in ldap.search(
        ldap.default_nc,
        "(altSecurityIdentities=*)",
        attributes=["sAMAccountName", "name", "altSecurityIdentities", "objectSid", "adminCount"],
    ):
        a = e["attributes"]
        vals = a.get("altSecurityIdentities") or []
        if isinstance(vals, str):
            vals = [vals]
        out.append(
            MappedAccount(
                name=a.get("sAMAccountName") or a.get("name") or "",
                dn=e["dn"],
                sid=a.get("objectSid"),
                alt_security_identities=list(vals),
                admin_count=a.get("adminCount"),
            )
        )
    return out


# Objects targeted by ESC5 (everything in Public Key Services except the templates).
ESC5_CONTAINERS = [
    ("NTAuthCertificates", "CN=NTAuthCertificates"),
    ("AIA", "CN=AIA"),
    ("CDP", "CN=CDP"),
    ("OID container", "CN=OID"),
    ("Certification Authorities", "CN=Certification Authorities"),
    ("Enrollment Services", "CN=Enrollment Services"),
    ("Certificate Templates container", "CN=Certificate Templates"),
    ("Public Key Services", ""),  # the container root itself
]


def collect_pki_objects(ldap: LdapClient) -> List[PkiObject]:
    """Fetch the non-template PKI objects and their security descriptors for ESC5.

    Includes the top containers plus the enterprise CA objects (Enrollment Services
    children) and root-CA objects (Certification Authorities children)."""
    out: List[PkiObject] = []
    base = ldap.pki_services_dn

    for label, rel in ESC5_CONTAINERS:
        dn = base if rel == "" else f"{rel},{base}"
        e = ldap.get_object(dn, attributes=["cn", "name", "nTSecurityDescriptor"], want_sd=True)
        if e is not None:
            out.append(PkiObject(name=label, dn=dn, kind="container", sd=_parse_sd(e)))

    # CA objects (enterprise + root) are high value writes under ESC5.
    for parent, kind in (
        (f"CN=Enrollment Services,{base}", "enterprise CA object"),
        (f"CN=Certification Authorities,{base}", "root CA object"),
    ):
        for e in ldap.search(parent, "(objectClass=*)", attributes=["cn", "name", "nTSecurityDescriptor"], want_sd=True):
            if e["dn"] == parent:
                continue
            a = e["attributes"]
            out.append(PkiObject(name=a.get("name") or a.get("cn") or e["dn"], dn=e["dn"], kind=kind, sd=_parse_sd(e)))

    return out
