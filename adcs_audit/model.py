"""
Core data model for adcs-audit: severities, families, findings and the global
assessment context that grading depends on.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class Severity(enum.IntEnum):
    """Ordered so the console/report can sort high-to-low and the CLI can set an
    exit code when anything CRITICAL is present."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name


class Family(str, enum.Enum):
    """The four families from the research article. The fix is usually a property
    of the family, so grouping by it is useful in a report."""

    TEMPLATE = "Template contents"
    ACCESS_CONTROL = "Access control"
    CA_CONFIG = "CA configuration"
    MAPPING = "Mapping"
    ENFORCEMENT = "Enforcement baseline"


@dataclass
class Finding:
    """A single audit result.

    Attributes mirror the article's per-path shape: what/where, how bad (graded by
    enforcement), the concrete evidence, who can reach it, the precise fix, and the
    detection event(s) that would catch exploitation.
    """

    esc_id: str  # e.g. "ESC1", or "ENFORCEMENT"
    family: Family
    title: str
    object_name: str  # template / CA / OID / account name
    summary: str  # one-line description of the condition found

    # Grading. base_severity is the "live on any DC" rating; severity is the final
    # enforcement-aware grade. grading_note explains any difference.
    base_severity: Severity = Severity.MEDIUM
    severity: Severity = Severity.MEDIUM
    enforcement_dependent: bool = False
    grading_note: str = ""

    object_dn: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    principals: List[str] = field(default_factory=list)  # who can reach it
    remediation: str = ""
    detection_events: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    remarks: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "esc_id": self.esc_id,
            "family": self.family.value,
            "title": self.title,
            "object": self.object_name,
            "object_dn": self.object_dn,
            "summary": self.summary,
            "severity": self.severity.label,
            "base_severity": self.base_severity.label,
            "enforcement_dependent": self.enforcement_dependent,
            "grading_note": self.grading_note,
            "evidence": self.evidence,
            "principals": self.principals,
            "remediation": self.remediation,
            "detection_events": self.detection_events,
            "references": self.references,
            "remarks": self.remarks,
        }


@dataclass
class Enforcement:
    """The domain controller's strong-binding posture, as read (or assumed).

    strong_binding_enforcement: HKLM\\...\\Kdc\\StrongCertificateBindingEnforcement
        0 = Disabled, 1 = Compatibility, 2 = Full Enforcement, None = not read.
    certificate_mapping_methods: HKLM\\...\\SCHANNEL\\CertificateMappingMethods
        bitfield; 0x4 = weak UPN method, 0x18 = modern Kerberos pair, None = not read.
    source: "registry" (actually read) or "assumed" (could not read -> Dec 2026 default).
    """

    strong_binding_enforcement: Optional[int] = None
    certificate_mapping_methods: Optional[int] = None
    source: str = "assumed"
    notes: List[str] = field(default_factory=list)

    @property
    def kdc_mode(self) -> str:
        v = self.effective_sbe
        return {0: "Disabled", 1: "Compatibility", 2: "Full Enforcement"}.get(v, "Unknown")

    @property
    def effective_sbe(self) -> int:
        """Effective StrongCertificateBindingEnforcement. Absent on a Dec 2026 build
        means Full Enforcement (2); that is the assumption when the value is unread."""
        if self.strong_binding_enforcement is None:
            return 2
        return self.strong_binding_enforcement

    @property
    def is_full_enforcement(self) -> bool:
        return self.effective_sbe >= 2

    @property
    def kdc_weakened(self) -> bool:
        """True only when we actually read a weakened value (0 or 1)."""
        return self.strong_binding_enforcement is not None and self.strong_binding_enforcement < 2

    @property
    def schannel_weak_upn(self) -> bool:
        """True when the 0x4 UPN mapping bit is actually set (read)."""
        return (
            self.certificate_mapping_methods is not None
            and bool(self.certificate_mapping_methods & 0x4)
        )

    @property
    def schannel_known_secure(self) -> bool:
        return (
            self.certificate_mapping_methods is not None
            and not (self.certificate_mapping_methods & 0x4)
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "strong_certificate_binding_enforcement": self.strong_binding_enforcement,
            "kdc_mode": self.kdc_mode,
            "certificate_mapping_methods": (
                hex(self.certificate_mapping_methods)
                if self.certificate_mapping_methods is not None
                else None
            ),
            "schannel_weak_upn_enabled": self.schannel_weak_upn,
            "notes": self.notes,
        }


@dataclass
class AuditContext:
    """Everything a check or the grader needs about the environment as a whole.

    Populated as collection proceeds. The combination flags (esc6/esc16/esc9 present)
    are what let the grader upgrade the otherwise-mitigated UPN paths, exactly as the
    article's section 5 combinations require.
    """

    domain: str = ""
    domain_sid: Optional[str] = None
    enforcement: Enforcement = field(default_factory=Enforcement)

    esc6_present: bool = False  # CA accepts SAN from request (EDITF_ATTRIBUTESUBJECTALTNAME2)
    esc16_present: bool = False  # SID extension globally suppressed on a CA
    esc9_templates: List[str] = field(default_factory=list)  # no-security-extension templates

    # Degraded-collection notes surfaced in the report (what we could not reach).
    collection_notes: List[str] = field(default_factory=list)
