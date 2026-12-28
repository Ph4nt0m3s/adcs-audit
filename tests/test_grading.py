"""Offline tests for the enforcement-aware grading - the tool's differentiator."""

from adcs_audit.grading import grade_schannel_mapping, grade_weak_mapping
from adcs_audit.model import Enforcement, Severity


def test_full_enforcement_assumed_mitigates_weak_mapping():
    # Absent values, source assumed -> Full Enforcement -> ESC9/16 UPN path is mitigated.
    enf = Enforcement(strong_binding_enforcement=None, source="assumed")
    sev, note = grade_weak_mapping(enf, Severity.CRITICAL)
    assert sev == Severity.INFO
    assert "Mitigated" in note and "Confirm on every DC" in note


def test_full_enforcement_read_mitigates_weak_mapping():
    enf = Enforcement(strong_binding_enforcement=2, source="registry")
    sev, _ = grade_weak_mapping(enf, Severity.CRITICAL)
    assert sev == Severity.INFO


def test_weakened_kdc_makes_weak_mapping_live():
    for mode in (0, 1):
        enf = Enforcement(strong_binding_enforcement=mode, source="registry")
        sev, note = grade_weak_mapping(enf, Severity.CRITICAL)
        assert sev == Severity.CRITICAL
        assert "LIVE" in note


def test_esc6_combo_revives_under_full_enforcement():
    enf = Enforcement(strong_binding_enforcement=2, source="registry")
    sev, note = grade_weak_mapping(enf, Severity.CRITICAL, esc6_combo=True)
    assert sev == Severity.CRITICAL
    assert "ESC6" in note


def test_privileged_target_surfaces_as_low_when_mitigated():
    enf = Enforcement(strong_binding_enforcement=2, source="registry")
    sev, _ = grade_weak_mapping(enf, Severity.HIGH, privileged=True)
    assert sev == Severity.LOW


def test_schannel_weak_upn_bit_live():
    enf = Enforcement(certificate_mapping_methods=0x4, source="registry")
    assert enf.schannel_weak_upn
    sev, note = grade_schannel_mapping(enf, Severity.HIGH)
    assert sev == Severity.HIGH and "0x4" in note


def test_schannel_secure_default():
    enf = Enforcement(certificate_mapping_methods=0x18, source="registry")
    assert not enf.schannel_weak_upn
    assert enf.schannel_known_secure


def test_enforcement_effective_default_is_full():
    enf = Enforcement()  # nothing read
    assert enf.is_full_enforcement
    assert not enf.kdc_weakened  # we did not *read* a weak value
    assert enf.kdc_mode == "Full Enforcement"
