"""
Security-descriptor parsing and ACL helpers.

Binary nTSecurityDescriptor / CA "Security" blobs are parsed with impacket's
ldaptypes (the same structures Windows uses). We expose a small, uniform ACE map so
the check modules can reason about rights without touching impacket directly.
"""

from __future__ import annotations

import re
from typing import Dict, List

from impacket.ldap import ldaptypes
from impacket.uuid import bin_to_string
from ldap3.protocol.formatters.formatters import format_sid

from .constants import (
    ADMIN_RID_PATTERN,
    ALL_EXTENDED_RIGHTS_GUID,
    BUILTIN_ADMIN_SIDS,
    ActiveDirectoryRights,
    CertificateAuthorityRights,
)

INHERITED_ACE = 0x10


class ParsedAce:
    """A merged view of every ACCESS_ALLOWED ACE for one SID on one object."""

    __slots__ = ("sid", "rights", "extended_rights", "inherited", "control_access")

    def __init__(self, sid: str):
        self.sid = sid
        self.rights = 0
        self.extended_rights: List[str] = []
        self.inherited = False
        # True when a plain ACCESS_ALLOWED_ACE (not object-specific) carries the
        # control-access bit, which MS-CRTD treats as "all control access" (enroll).
        self.control_access = False

    def has_right(self, right: int) -> bool:
        return bool(self.rights & right)


class SecurityDescriptor:
    """Parsed security descriptor: owner plus a {sid: ParsedAce} map."""

    def __init__(self, raw: bytes):
        sd = ldaptypes.SR_SECURITY_DESCRIPTOR()
        sd.fromString(raw)
        self.raw = raw
        self.owner = format_sid(sd["OwnerSid"].getData())
        self.aces: Dict[str, ParsedAce] = {}

        dacl = sd["Dacl"]
        if dacl is None:
            return

        for ace in dacl["Data"]:
            ace_type = ace["AceType"]
            # Only ACCESS_ALLOWED and ACCESS_ALLOWED_OBJECT grant rights.
            if ace_type not in (
                ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE,
                ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE,
            ):
                continue

            sid = format_sid(ace["Ace"]["Sid"].getData())
            parsed = self.aces.get(sid)
            if parsed is None:
                parsed = ParsedAce(sid)
                self.aces[sid] = parsed
            parsed.inherited = parsed.inherited or bool(ace["AceFlags"] & INHERITED_ACE)

            mask = ace["Ace"]["Mask"]["Mask"]

            if ace_type == ldaptypes.ACCESS_ALLOWED_ACE.ACE_TYPE:
                parsed.rights |= mask
                if mask & ActiveDirectoryRights.EXTENDED_RIGHT:
                    parsed.control_access = True
            else:  # ACCESS_ALLOWED_OBJECT_ACE
                parsed.rights |= mask
                if ace["Ace"].hasFlag(
                    ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
                ):
                    guid = bin_to_string(ace["Ace"]["ObjectType"]).lower()
                else:
                    # No GUID on a control-access ACE == all extended rights.
                    guid = ALL_EXTENDED_RIGHTS_GUID
                parsed.extended_rights.append(guid)


# ---------------------------------------------------------------------------
# Typed convenience wrappers (so callers read rights in the right vocabulary)
# ---------------------------------------------------------------------------


def ad_rights(mask: int) -> ActiveDirectoryRights:
    return ActiveDirectoryRights(mask & 0xFFFFFFFF)


def ca_rights(mask: int) -> CertificateAuthorityRights:
    return CertificateAuthorityRights(mask & 0xFFFFFFFF)


def decode_flags(enum_cls, value: int) -> List[str]:
    """Return the set flag names in an IntFlag value (ignoring the zero member)."""
    if value is None:
        return []
    out = []
    for member in enum_cls:
        if member.value and (value & member.value) == member.value:
            out.append(member.name)
    return out


_ADMIN_RE = re.compile(ADMIN_RID_PATTERN)


def is_admin_sid(sid: str) -> bool:
    """True for tier-zero principals (built-in admins, DAs/EAs, DCs, krbtgt, etc.)."""
    if sid in BUILTIN_ADMIN_SIDS:
        return True
    return _ADMIN_RE.match(sid) is not None
