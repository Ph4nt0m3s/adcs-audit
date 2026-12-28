# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to semantic
versioning.

## [0.1.0] - 2026-12-28

Initial release.

### Added
- Read-only LDAP collection of certificate templates, enterprise CAs, issuance
  policies, explicit certificate mappings and the non-template PKI objects.
- Detection for the full ESC1-ESC17 catalog:
  - Template contents: ESC1, ESC2, ESC3, ESC9, ESC15, ESC17.
  - Access control: ESC4 (template ACLs), ESC5 (NTAuth/AIA/CDP/OID/CA object ACLs),
    ESC7 (ManageCA / ManageCertificates), ESC13 (issuance-policy group link).
  - CA configuration: ESC6, ESC11, ESC16 (read over MS-RRP), ESC8 (web-enrollment
    reachability probe).
  - Mapping: ESC10 (Schannel), ESC14 (weak `altSecurityIdentities`).
  - ESC12 included as a scope note (host/HSM; not remotely detectable).
- Enforcement-aware grading: reads `StrongCertificateBindingEnforcement` (KDC) and
  `CertificateMappingMethods` (Schannel) over MS-RRP where possible, and grades the
  UPN/weak-mapping paths accordingly. Degrades gracefully when the DC registry cannot
  be read, assuming the December 2026 Full-Enforcement default and saying so.
- Console (colored), JSON (`--json`) and Markdown (`--markdown`) reports. Non-zero
  exit code when any critical finding is present.
- Offline unit tests for flag decoding, severity grading and mapping classification.
