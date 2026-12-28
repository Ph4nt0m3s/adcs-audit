"""Offline tests for SID admin detection and altSecurityIdentities classification."""

from adcs_audit.checks.mapping import classify_altsecid
from adcs_audit.security import is_admin_sid

DOM = "S-1-5-21-1160484376-3550402354-3159738296"


def test_builtin_admin_sids():
    assert is_admin_sid("S-1-5-32-544")  # Administrators
    assert is_admin_sid("S-1-5-9")  # Enterprise DCs


def test_domain_admin_rids():
    assert is_admin_sid(f"{DOM}-500")  # Administrator
    assert is_admin_sid(f"{DOM}-512")  # Domain Admins
    assert is_admin_sid(f"{DOM}-519")  # Enterprise Admins
    assert is_admin_sid(f"{DOM}-502")  # krbtgt


def test_nonadmin_sids():
    assert not is_admin_sid(f"{DOM}-1102")  # alice
    assert not is_admin_sid(f"{DOM}-513")  # Domain Users
    assert not is_admin_sid("S-1-5-11")  # Authenticated Users


def test_altsecid_strong_issuer_serial():
    v = "X509:<I>DC=test,DC=corp,CN=CORP-CA<SR>1200000000000000"
    assert classify_altsecid(v) == "strong"


def test_altsecid_strong_ski_and_pubkey():
    assert classify_altsecid("X509:<SKI>aabbccddeeff") == "strong"
    assert classify_altsecid("X509:<SHA1-PUKEY>aabbccddeeff") == "strong"


def test_altsecid_weak_subject_only():
    assert classify_altsecid("X509:<S>CN=weakmap-carol") == "weak"


def test_altsecid_weak_issuer_subject():
    v = "X509:<I>DC=test,DC=corp,CN=CORP-CA<S>CN=carol"
    assert classify_altsecid(v) == "weak"


def test_altsecid_weak_email():
    assert classify_altsecid("X509:<RFC822>carol@corp.test") == "weak"


def test_altsecid_other_non_x509():
    assert classify_altsecid("Kerberos:carol@CORP.TEST") == "other"
