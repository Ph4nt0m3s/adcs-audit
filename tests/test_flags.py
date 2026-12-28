"""Offline tests for flag decoding and template capability predicates."""

from adcs_audit.collectors import Template, _u32
from adcs_audit.constants import CertificateNameFlag, EnrollmentFlag
from adcs_audit.security import decode_flags


def test_u32_masks_signed_build_from_ad():
    # Build-from-AD is stored as the signed int -2113929216 == 0x82000000.
    assert _u32(-2113929216) == 0x82000000
    assert _u32(1) == 1
    assert _u32(None) == 0


def test_decode_enrollee_supplies_subject():
    flags = decode_flags(CertificateNameFlag, 0x00000001)
    assert "ENROLLEE_SUPPLIES_SUBJECT" in flags


def test_decode_no_security_extension():
    flags = decode_flags(EnrollmentFlag, 0x00080000)
    assert "NO_SECURITY_EXTENSION" in flags


def test_decode_build_from_ad_has_no_ess():
    # 0x82000000 = SUBJECT_REQUIRE_DIRECTORY_PATH | SUBJECT_ALT_REQUIRE_UPN
    flags = decode_flags(CertificateNameFlag, 0x82000000)
    assert "ENROLLEE_SUPPLIES_SUBJECT" not in flags
    assert "SUBJECT_ALT_REQUIRE_UPN" in flags


def _template(**kw):
    defaults = dict(
        name="T", display_name="T", dn="CN=T", schema_version=2, name_flag=0,
        enrollment_flag=0, private_key_flag=0, ra_signatures=0, eku_oids=[],
        eku_names=[], application_policies=[], certificate_policies=[], sd=None,
    )
    defaults.update(kw)
    return Template(**defaults)


def test_esc1_shape_predicates():
    t = _template(
        name_flag=CertificateNameFlag.ENROLLEE_SUPPLIES_SUBJECT,
        eku_oids=["1.3.6.1.5.5.7.3.2"], eku_names=["Client Authentication"],
    )
    assert t.enrollee_supplies_subject
    assert t.client_authentication
    assert not t.requires_approval


def test_any_purpose_implies_agent_and_client():
    t = _template(eku_oids=["2.5.29.37.0"], eku_names=["Any Purpose"])
    assert t.any_purpose
    assert t.client_authentication
    assert t.enrollment_agent  # ESC2 implies ESC3


def test_empty_eku_is_any_purpose():
    t = _template(eku_oids=[], eku_names=[])
    assert t.any_purpose


def test_no_security_extension_predicate():
    t = _template(
        enrollment_flag=EnrollmentFlag.NO_SECURITY_EXTENSION,
        eku_names=["Client Authentication"], eku_oids=["1.3.6.1.5.5.7.3.2"],
    )
    assert t.no_security_extension and t.client_authentication


def test_manager_approval_gates_template():
    t = _template(enrollment_flag=EnrollmentFlag.PEND_ALL_REQUESTS)
    assert t.requires_manager_approval and t.requires_approval
