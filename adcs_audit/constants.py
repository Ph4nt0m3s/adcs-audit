"""
Constants for adcs-audit.

Everything here is public protocol/specification data (MS-CRTD, MS-WCCE, MS-ADTS,
well-known SIDs, KB5014754) or the OID catalog that any AD CS tool uses. None of it
is secret or environment-specific. Values are grouped by what they describe so the
check modules can import exactly what they need.
"""

from enum import IntFlag

# ---------------------------------------------------------------------------
# Object identifiers (EKU / application policy, and the SID security extension)
# ---------------------------------------------------------------------------

# The szOID_NTDS_CA_SECURITY_EXT extension carrying the account SID (KB5014754).
SID_SECURITY_EXTENSION_OID = "1.3.6.1.4.1.311.25.2"

# EKU OIDs whose *name* we care about for logon / agent / server classification.
EKU_CLIENT_AUTHENTICATION = "1.3.6.1.5.5.7.3.2"
EKU_SERVER_AUTHENTICATION = "1.3.6.1.5.5.7.3.1"
EKU_SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
EKU_PKINIT_CLIENT_AUTH = "1.3.6.1.5.2.3.4"
EKU_CERTIFICATE_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
EKU_ANY_PURPOSE = "2.5.29.37.0"

# OID -> human readable name. Only the subset relevant to the escalation catalog.
OID_TO_STR_MAP = {
    EKU_SERVER_AUTHENTICATION: "Server Authentication",
    EKU_CLIENT_AUTHENTICATION: "Client Authentication",
    "1.3.6.1.5.5.7.3.3": "Code Signing",
    "1.3.6.1.5.5.7.3.4": "Secure Email",
    "1.3.6.1.5.5.7.3.8": "Time Stamping",
    "1.3.6.1.5.5.7.3.9": "OCSP Signing",
    EKU_SMART_CARD_LOGON: "Smart Card Logon",
    EKU_CERTIFICATE_REQUEST_AGENT: "Certificate Request Agent",
    "1.3.6.1.4.1.311.10.3.4": "Encrypting File System",
    "1.3.6.1.4.1.311.10.3.12": "Document Signing",
    "1.3.6.1.4.1.311.20.1": "CTL Usage",
    "1.3.6.1.4.1.311.21.5": "Private Key Archival",
    "1.3.6.1.4.1.311.21.6": "Key Recovery Agent",
    EKU_PKINIT_CLIENT_AUTH: "PKINIT Client Authentication",
    "1.3.6.1.5.2.3.5": "KDC Authentication",
    EKU_ANY_PURPOSE: "Any Purpose",
}

# EKUs (by resolved name) that permit a certificate to log a user in.
CLIENT_LOGON_EKUS = {
    "Client Authentication",
    "Smart Card Logon",
    "PKINIT Client Authentication",
}

# ---------------------------------------------------------------------------
# Certificate template flags (MS-CRTD)
# ---------------------------------------------------------------------------


class CertificateNameFlag(IntFlag):
    """msPKI-Certificate-Name-Flag (MS-CRTD 2.28)."""

    NONE = 0x00000000
    ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
    ADD_EMAIL = 0x00000002
    ADD_OBJ_GUID = 0x00000004
    OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME = 0x00000008
    ADD_DIRECTORY_PATH = 0x00000100
    ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME = 0x00010000
    SUBJECT_ALT_REQUIRE_DOMAIN_DNS = 0x00400000
    SUBJECT_ALT_REQUIRE_SPN = 0x00800000
    SUBJECT_ALT_REQUIRE_DIRECTORY_GUID = 0x01000000
    SUBJECT_ALT_REQUIRE_UPN = 0x02000000
    SUBJECT_ALT_REQUIRE_EMAIL = 0x04000000
    SUBJECT_ALT_REQUIRE_DNS = 0x08000000
    SUBJECT_REQUIRE_DNS_AS_CN = 0x10000000
    SUBJECT_REQUIRE_EMAIL = 0x20000000
    SUBJECT_REQUIRE_COMMON_NAME = 0x40000000
    SUBJECT_REQUIRE_DIRECTORY_PATH = 0x80000000


class EnrollmentFlag(IntFlag):
    """msPKI-Enrollment-Flag (MS-CRTD 2.26)."""

    NONE = 0x00000000
    INCLUDE_SYMMETRIC_ALGORITHMS = 0x00000001
    PEND_ALL_REQUESTS = 0x00000002
    PUBLISH_TO_KRA_CONTAINER = 0x00000004
    PUBLISH_TO_DS = 0x00000008
    AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE = 0x00000010
    AUTO_ENROLLMENT = 0x00000020
    PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT = 0x00000040
    DOMAIN_AUTHENTICATION_NOT_REQUIRED = 0x00000080
    USER_INTERACTION_REQUIRED = 0x00000100
    ADD_TEMPLATE_NAME = 0x00000200
    REMOVE_INVALID_CERTIFICATE_FROM_PERSONAL_STORE = 0x00000400
    ALLOW_ENROLL_ON_BEHALF_OF = 0x00000800
    ADD_OCSP_NOCHECK = 0x00001000
    ENABLE_KEY_REUSE_ON_NT_TOKEN_KEYSET_STORAGE_FULL = 0x00002000
    NOREVOCATIONINFOINISSUEDCERTS = 0x00004000
    INCLUDE_BASIC_CONSTRAINTS_FOR_EE_CERTS = 0x00008000
    ALLOW_PREVIOUS_APPROVAL_KEYBASEDRENEWAL_VALIDATE_REENROLLMENT = 0x00010000
    ISSUANCE_POLICIES_FROM_REQUEST = 0x00020000
    SKIP_AUTO_RENEWAL = 0x00040000
    NO_SECURITY_EXTENSION = 0x00080000


class PrivateKeyFlag(IntFlag):
    """msPKI-Private-Key-Flag (MS-CRTD 2.27), subset used for reporting."""

    NONE = 0x00000000
    REQUIRE_PRIVATE_KEY_ARCHIVAL = 0x00000001
    EXPORTABLE_KEY = 0x00000010
    STRONG_KEY_PROTECTION_REQUIRED = 0x00000020


# ---------------------------------------------------------------------------
# Access control rights (MS-ADTS / MS-CRTD)
# ---------------------------------------------------------------------------


class ActiveDirectoryRights(IntFlag):
    """ADS_RIGHTS for directory objects."""

    CREATE_CHILD = 0x00000001
    DELETE_CHILD = 0x00000002
    LIST_CHILDREN = 0x00000004
    SELF = 0x00000008
    READ_PROPERTY = 0x00000010
    WRITE_PROPERTY = 0x00000020
    DELETE_TREE = 0x00000040
    LIST_OBJECT = 0x00000080
    EXTENDED_RIGHT = 0x00000100
    DELETE = 0x00010000
    READ_CONTROL = 0x00020000
    WRITE_DACL = 0x00040000
    WRITE_OWNER = 0x00080000
    SYNCHRONIZE = 0x00100000
    ACCESS_SYSTEM_SECURITY = 0x01000000
    GENERIC_READ = 0x00020094
    GENERIC_WRITE = 0x00020028
    GENERIC_EXECUTE = 0x00020004
    GENERIC_ALL = 0x000F01FF


# Certificate template objects reuse the AD rights mask; alias for clarity.
CertificateRights = ActiveDirectoryRights
IssuancePolicyRights = ActiveDirectoryRights


class CertificateAuthorityRights(IntFlag):
    """CA access mask (MS-CSRA / Certify). Used for ESC7."""

    MANAGE_CA = 0x00000001
    MANAGE_CERTIFICATES = 0x00000002
    AUDITOR = 0x00000004
    OPERATOR = 0x00000008
    READ = 0x00000100
    ENROLL = 0x00000200


# Writes that let a principal rewrite an object (ESC4/ESC5/ESC13).
DANGEROUS_OBJECT_WRITES = (
    ActiveDirectoryRights.GENERIC_ALL,
    ActiveDirectoryRights.WRITE_OWNER,
    ActiveDirectoryRights.WRITE_DACL,
    ActiveDirectoryRights.GENERIC_WRITE,
)

# ---------------------------------------------------------------------------
# CA registry flags (MS-WCCE / certutil)
# ---------------------------------------------------------------------------

EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000  # EditFlags bit -> ESC6
IF_ENFORCEENCRYPTICERTREQUEST = 0x00000200  # InterfaceFlags bit -> ESC11 (when unset)

# ---------------------------------------------------------------------------
# Extended rights (MS-ADTS CN=Extended-Rights)
# ---------------------------------------------------------------------------

ENROLL_RIGHT_GUID = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
AUTOENROLL_RIGHT_GUID = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
ALL_EXTENDED_RIGHTS_GUID = "00000000-0000-0000-0000-000000000000"

# ---------------------------------------------------------------------------
# groupType bits (MS-ADTS 2.2.12)
# ---------------------------------------------------------------------------

GROUP_TYPE_UNIVERSAL = 0x00000008
GROUP_TYPE_SECURITY_ENABLED = 0x80000000

# ---------------------------------------------------------------------------
# Well-known SIDs / RIDs for naming and admin detection
# ---------------------------------------------------------------------------

WELLKNOWN_SIDS = {
    "S-1-0-0": "Nobody",
    "S-1-1-0": "Everyone",
    "S-1-5-7": "Anonymous",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-10": "Principal Self",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "Local System",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-547": "BUILTIN\\Power Users",
    "S-1-5-32-548": "BUILTIN\\Account Operators",
    "S-1-5-32-549": "BUILTIN\\Server Operators",
    "S-1-5-32-550": "BUILTIN\\Print Operators",
    "S-1-5-32-551": "BUILTIN\\Backup Operators",
}

WELLKNOWN_RIDS = {
    "500": "Administrator",
    "501": "Guest",
    "502": "krbtgt",
    "512": "Domain Admins",
    "513": "Domain Users",
    "514": "Domain Guests",
    "515": "Domain Computers",
    "516": "Domain Controllers",
    "517": "Cert Publishers",
    "518": "Schema Admins",
    "519": "Enterprise Admins",
    "520": "Group Policy Creator Owners",
    "521": "Read-only Domain Controllers",
    "526": "Key Admins",
    "527": "Enterprise Key Admins",
}

# "Broad / low-privileged" principals: granting enroll or write to any of these on a
# sensitive object is a finding regardless of who the current auditor is. The domain
# RIDs (513/515) are matched by suffix at runtime.
BROAD_LOWPRIV_SIDS = {"S-1-1-0", "S-1-5-11", "S-1-5-32-545"}
BROAD_LOWPRIV_RIDS = {"513", "515"}  # Domain Users, Domain Computers

# Admin RIDs/SIDs for is_admin_sid (tier-zero principals we do NOT flag as attackers).
ADMIN_RID_PATTERN = r"^S-1-5-21-.+-(498|500|502|512|516|517|518|519|521|526|527)$"
BUILTIN_ADMIN_SIDS = {
    "S-1-5-9",  # Enterprise Domain Controllers
    "S-1-5-32-544",  # Administrators
    "S-1-5-32-548",  # Account Operators
    "S-1-5-32-549",  # Server Operators
    "S-1-5-32-550",  # Print Operators
    "S-1-5-32-551",  # Backup Operators
    "S-1-5-18",  # Local System
}
