"""
Shared ACE analysis: who can enroll, and who holds a dangerous write.

Implements the MS-CRTD enrollment rules and the "can rewrite this object" test used
by ESC1/2/3/9/15/17 (enrollment) and ESC4/ESC5/ESC13 (write).
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .constants import (
    ALL_EXTENDED_RIGHTS_GUID,
    BROAD_LOWPRIV_RIDS,
    BROAD_LOWPRIV_SIDS,
    DANGEROUS_OBJECT_WRITES,
    ENROLL_RIGHT_GUID,
    ActiveDirectoryRights,
)
from .security import SecurityDescriptor

# Raw generic-right bits (top nibble). AD usually stores generic rights expanded into
# the specific mask, but an ACE can also carry the raw generic bit, so we match both.
GENERIC_ALL_BIT = 0x10000000
GENERIC_WRITE_BIT = 0x40000000


def _has(mask: int, right) -> bool:
    """True only when ALL bits of `right` are present in `mask` (IntFlag semantics).

    This matters because the expanded masks overlap: GENERIC_WRITE (0x20028) shares
    READ_CONTROL (0x20000) with every readable ACE, so a plain `mask & right` test
    would flag anyone who can read the object."""
    r = int(right)
    return (mask & r) == r


# Dangerous writes: single-bit rights are matched directly; the composite generic
# masks are matched either fully-expanded or via their raw generic bit.
def _dangerous_write_names(mask: int) -> List[str]:
    names = []
    if _has(mask, ActiveDirectoryRights.GENERIC_ALL) or (mask & GENERIC_ALL_BIT):
        names.append("GenericAll")
    if mask & ActiveDirectoryRights.WRITE_OWNER:
        names.append("WriteOwner")
    if mask & ActiveDirectoryRights.WRITE_DACL:
        names.append("WriteDacl")
    if _has(mask, ActiveDirectoryRights.GENERIC_WRITE) or (mask & GENERIC_WRITE_BIT):
        names.append("GenericWrite")
    return names


def sid_can_enroll(ace) -> bool:
    """MS-CRTD enrollment test for a single parsed ACE."""
    has_ext = bool(ace.rights & ActiveDirectoryRights.EXTENDED_RIGHT)
    if has_ext and ENROLL_RIGHT_GUID in ace.extended_rights:
        return True
    if has_ext and ALL_EXTENDED_RIGHTS_GUID in ace.extended_rights:
        return True
    if ace.control_access:  # plain ACCESS_ALLOWED with control-access bit == all control access
        return True
    if _has(ace.rights, ActiveDirectoryRights.GENERIC_ALL) or (ace.rights & GENERIC_ALL_BIT):
        return True
    return False


def enrollers(sd: Optional[SecurityDescriptor]) -> List[str]:
    """SIDs granted enrollment on the object."""
    if sd is None:
        return []
    return [sid for sid, ace in sd.aces.items() if sid_can_enroll(ace)]


def is_broad_lowpriv(sid: str) -> bool:
    """Everyone / Authenticated Users / Users / Domain Users / Domain Computers."""
    if sid in BROAD_LOWPRIV_SIDS:
        return True
    rid = sid.rsplit("-", 1)[-1]
    return sid.startswith("S-1-5-21-") and rid in BROAD_LOWPRIV_RIDS


def dangerous_writers(sd: Optional[SecurityDescriptor]) -> Dict[str, List[str]]:
    """Map SID -> list of dangerous write right names held on the object.

    A full WriteProperty over the whole object (All-Extended-Rights GUID) is included
    because it lets the holder rewrite the name/enrollment flags."""
    out: Dict[str, List[str]] = {}
    if sd is None:
        return out
    for sid, ace in sd.aces.items():
        names = _dangerous_write_names(ace.rights)
        if (
            (ace.rights & ActiveDirectoryRights.WRITE_PROPERTY)
            and (ace.rights & ActiveDirectoryRights.EXTENDED_RIGHT)
            and ALL_EXTENDED_RIGHTS_GUID in ace.extended_rights
        ):
            names.append("WriteProperty(all)")
        if names:
            out[sid] = names
    return out


def enrollable_summary(
    sd: Optional[SecurityDescriptor],
    auditor_sids,
) -> Tuple[bool, bool, List[str]]:
    """Return (auditor_can_enroll, lowpriv_can_enroll, enrolling_sids).

    lowpriv_can_enroll is true when ANY broad low-privileged principal can enroll,
    which is what makes a misconfigured template reachable by the whole domain."""
    enrolling = enrollers(sd)
    auditor_can = any(s in auditor_sids for s in enrolling)
    lowpriv_can = any(is_broad_lowpriv(s) for s in enrolling)
    return auditor_can, lowpriv_can, enrolling
