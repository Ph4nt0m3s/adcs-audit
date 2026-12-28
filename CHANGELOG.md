# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to semantic
versioning.

## [0.2.0] - 2026-12-28

### Added
- **Test mode (`--test`, alias `--exploit-plan`)** for authorized engagements: in
  addition to the audit, print a per-finding *exploitation playbook* - the exact
  Certipy (and, where it is the standard Windows tool, Certify) command sequence that
  reproduces each finding, with the finding's real parameters substituted (CA
  name/host, template, target principal, domain SID, OID link, enforcement posture).
  Operator-controlled values use documented placeholders (`<attacker-user>`,
  `<attacker-password>`, …) listed once at the top. An "authorized testing only"
  disclaimer prints at the top of every test-mode report.
- Playbooks flow into all three renderers: console, `--markdown` and `--json`
  (`exploit_plan` per finding, plus `mode`, `authorized_use_notice` and a
  `placeholder_glossary`).
- Enforcement-aware honesty carries into the plans: a downgraded path (e.g. ESC9 at
  INFO under Full Enforcement) is marked `CONDITIONAL` and states the precondition it
  needs and that it is expected to fail on the audited posture. Findings with no
  attack (the enforcement baseline, ESC12, an unreachable ESC8 surface, the ESC2/3
  target template) are marked `NO ATTACK` with the reason.
- New module `adcs_audit/testplan.py` (pure, deterministic command generator) and
  offline unit tests for it.

### Notes
- The tool stays **read-only**: test mode only PRINTS commands; it never enrolls,
  requests certificates, relays, writes to AD/CA, or runs Certipy.
- Every emitted Certipy command was validated against **Certipy 5.1.0**'s argument
  surface. In particular, `certipy template`/`account` do not accept `-ca` in 5.1.0,
  so those steps use the LDAP form (`-u/-p/-dc-ip`) rather than the bundled CA args.
- Audit mode is unchanged and remains the default; its console/Markdown/JSON output is
  byte-for-byte as in 0.1.0.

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
