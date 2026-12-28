# adcs-audit

**A read-only, enforcement-aware auditor for the Active Directory Certificate Services escalation paths ESC1 through ESC17.** It enumerates your PKI the way an attacker would, grades each finding against the domain controller's *actual* strong-certificate-binding posture, and tells you the exact evidence, the precise fix, and the event that would catch exploitation - for every one of the seventeen paths.

```
$ adcs-audit -u alice@corp.test -p 'Summer2025!' -dc-ip 172.16.155.10
```

## What it is

`adcs-audit` is a defensive assessment tool. Point it at a domain controller with any low-privileged account and it produces a prioritized report of the AD CS misconfigurations in the forest - misconfigured templates, dangerous ACLs, risky CA flags and weak certificate-to-account mappings - with severity graded by whether the 2025 strong-binding enforcement actually stops each one on *your* domain controllers.

## What it is **not**

It is **read-only and defensive**. It audits; it does **not** enroll, it does **not** request or forge certificates, it does **not** exploit anything, and it never writes to the directory or to the CA. It performs only LDAP searches and remote-registry (RRP) *reads*. **It is safe to run in production.**

For an **authorized** penetration test there is an opt-in [**test mode**](#test-mode--exploitation-playbook) (`--test`) that additionally *prints* the exact Certipy/Certify commands to reproduce each finding. Even in test mode the tool only emits text - it never runs an attack itself. The offensive counterparts that actually enroll and exploit are Certipy and Certify; this tool points you at them but deliberately runs neither.

## Why it is different

Most AD CS tooling predates the February/September 2025 enforcement rollout and flags templates in a vacuum, implicitly assuming the old, permissive `StrongCertificateBindingEnforcement = 1`. On a current (December 2026) domain controller that assumption is wrong, and it changes which findings actually matter:

- Paths where the requester owns the identity, where a mis-granted CA role issues a genuine certificate, or where a real group link escalates a real identity are a **live domain compromise on any domain controller** - ESC1, ESC2, ESC3, ESC4, ESC5, ESC7, ESC8, ESC11, ESC13. Strong binding does nothing for them.
- The pure weak-mapping tricks - classic ESC9/ESC16 by UPN, ESC10, and weak ESC14 mappings - are **dead under Full Enforcement** and only come back if someone weakened a domain controller (or combined them with ESC6).

`adcs-audit` reads the KDC's `StrongCertificateBindingEnforcement` and Schannel's `CertificateMappingMethods` where it can and grades accordingly. A weak-mapping path on a hardened DC is reported as *conditional / mitigated*; the same path on a DC someone set back to Compatibility is reported *critical*; and a weakened enforcement value is itself a high-severity finding. If it cannot read those values (a low-privileged user normally cannot), it says so, assumes the modern Full-Enforcement default, and tells you to confirm on the DC.

## Features

- One code path that runs on **Linux and Windows** (pure-Python: `ldap3`, `impacket`, `cryptography`).
- Robust authentication: password, NTLM hash (pass-the-hash), Kerberos (`-k` / `KRB5CCNAME`), or integrated current-user auth on a domain-joined Windows host. LDAPS + SIMPLE bind first, so it works against a DC that enforces LDAP signing and channel binding.
- Full ESC1-ESC17 coverage, reaching **where `certipy find` does not**: template object ACLs, the other PKI-container ACLs, CA role holders, CA registry flags, issuance-policy group links, and explicit `altSecurityIdentities` mappings.
- **Enforcement-aware severity**, with every finding stating both its base rating and its graded rating and why they differ.
- Every finding carries concrete **evidence** (exact flags, ACE principals and rights, OID link target, registry value), the principals who can reach it, the **precise remediation**, and the **detection event(s)**.
- Console report (colored on a TTY), machine-readable `--json`, and `--markdown`. Non-zero exit code when any critical finding is present, so it drops into a pipeline.
- Degrades gracefully: when a data source is unreachable (RRP blocked, a container unreadable) it reports what it could not check instead of crashing or silently skipping.

## The catalog it checks

| ESC | Family | What it is | How `adcs-audit` detects it |
| --- | --- | --- | --- |
| ESC1 | Template | Enrollee-supplies-subject + client-logon EKU, low-priv enroll, no approval | Reads `msPKI-Certificate-Name-Flag`, EKUs, enrollment flags and the template DACL (LDAP) |
| ESC2 | Template | Any-Purpose or empty EKU | EKU set is Any Purpose / empty, enrollable, no approval (LDAP) |
| ESC3 | Template | Certificate Request Agent EKU (agent certificate source) | EKU contains Request Agent / Any Purpose, enrollable (LDAP); flags v1 client-auth targets |
| ESC4 | Access control | Write access over a template object | Parses the template `nTSecurityDescriptor` for non-tier-zero WriteDacl/WriteOwner/GenericWrite/GenericAll/owner (LDAP) |
| ESC5 | Access control | Write access over NTAuth/AIA/CDP/OID/CA objects | Parses the DACL of every non-template PKI object and CA object (LDAP) |
| ESC6 | CA configuration | `EDITF_ATTRIBUTESUBJECTALTNAME2` (CA accepts SAN from request) | Reads the CA policy `EditFlags` over RRP |
| ESC7 | Access control | `ManageCA` / `ManageCertificates` on the CA | Parses the CA `Security` descriptor read over RRP |
| ESC8 | CA configuration | Web enrollment reachable (NTLM relay target) | HTTP(S) probe of `/certsrv/` (EPA noted as verify-manually) |
| ESC9 | Template / mapping | `CT_FLAG_NO_SECURITY_EXTENSION` on a logon template | Reads the enrollment flag (LDAP); graded against enforcement + ESC6 |
| ESC10 | Mapping | Schannel `CertificateMappingMethods` has the 0x4 UPN bit | Reads the SCHANNEL registry value over RRP |
| ESC11 | CA configuration | RPC packet privacy not enforced (`IF_ENFORCEENCRYPTICERTREQUEST` unset) | Reads the CA `InterfaceFlags` over RRP |
| ESC12 | Host / HSM | Local shell on a CA with a vulnerable YubiHSM | **Out of scope** - host/HSM issue; reported as a scope note |
| ESC13 | Access control / policy | Issuance policy OID linked to a privileged group | Reads `msDS-OIDToGroupLink`, resolves the group, checks privilege/universal/empty (LDAP) |
| ESC14 | Mapping | Weak `altSecurityIdentities` explicit mapping | Enumerates mapped accounts and classifies each value strong/weak (LDAP); graded against enforcement |
| ESC15 | Template | Schema v1 enrollee-supplies-subject (CVE-2024-49019) | Reads schema version + name flag (LDAP); flagged as a patch-dependent candidate |
| ESC16 | CA configuration / mapping | SID security extension in `DisableExtensionList` (CA-wide ESC9) | Reads `DisableExtensionList` over RRP; graded against enforcement + ESC6 |
| ESC17 | Template | Enrollee-supplies-subject + Server Authentication EKU | Reads name flag + server-auth EKU (LDAP) |

## Install

Pure-Python and cross-platform. Python 3.10+.

### Linux (pentest box)

```bash
git clone https://github.com/ph4nt0m3s/adcs-audit.git
cd adcs-audit
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
pip install -e .            # provides the `adcs-audit` console script
```

### Windows (admin workstation, PowerShell)

```powershell
git clone https://github.com/ph4nt0m3s/adcs-audit.git
cd adcs-audit
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

You can always run it without installing the script via `python -m adcs_audit ...`.

## Usage

```
adcs-audit -dc-ip <DC_IP> [-u user[@domain]] [-p password | -hashes [LM]:NT | -k] [options]
```

### Examples

```bash
# Linux, explicit credentials (the lab regression target):
adcs-audit -u alice@corp.test -p 'Summer2025!' -dc-ip 172.16.155.10

# Pass-the-hash:
adcs-audit -u alice -d corp.test -hashes :a1b2c3... -dc-ip 172.16.155.10

# Kerberos (ccache in KRB5CCNAME), naming the DC for SPNs:
adcs-audit -u alice -d corp.test -k -dc-ip 172.16.155.10 -dc-host DC01.corp.test

# Windows, domain-joined, current user (integrated):
adcs-audit -dc-ip 172.16.155.10

# Machine-readable output for a pipeline, and a Markdown report for the ticket:
adcs-audit -u alice@corp.test -p '...' -dc-ip 172.16.155.10 --json out.json --markdown out.md

# LDAP-only (skip the remote-registry and web probes):
adcs-audit -u alice@corp.test -p '...' -dc-ip 172.16.155.10 --no-rrp --no-web

# Authorized engagement: also print the per-finding Certipy/Certify exploitation playbook
# into the Markdown deliverable (test mode - still read-only, it only prints commands):
adcs-audit -u alice@corp.test -p '...' -dc-ip 172.16.155.10 --test --markdown report.md
```

Run `adcs-audit -h` for the full option list.

### Sample output (sanitized)

```
== adcs-audit ==  v0.2.0
Domain            : CORP.TEST
Domain SID        : S-1-5-21-...
Enforcement source: assumed
KDC strong binding: Full Enforcement (StrongCertificateBindingEnforcement=absent/unread)
Schannel mapping  : CertificateMappingMethods=absent/unread (weak 0x4 bit set: False)

Findings by severity: CRITICAL:6  HIGH:2  MEDIUM:1  LOW:0  INFO:6

================ CRITICAL (6) ================

[CRITICAL] ESC1  Enrollee supplies subject on a client-authentication template
  Object      : Lab-ESC1  (CN=Lab-ESC1,CN=Certificate Templates,...)
  What        : Requester chooses the SAN and the template issues a logon certificate.
  Grading     : Not mitigated by strong binding: the requester owns both the SAN SID URL locator and the validator.
  Who         : CORP.TEST\Domain Users
  Evidence    :
                - enrollee_supplies_subject: True
                - extended_key_usage: [Client Authentication]
                - msPKI-Certificate-Name-Flag: [ENROLLEE_SUPPLIES_SUBJECT]
                - requires_manager_approval: False
  Fix         : Set the subject to 'Build from this Active Directory information' ...
  Detect      :
                - CA 4886/4887 where the Requester differs from the identity in the certificate SAN
                - DC 4768 (PKINIT TGT) for the impersonated account

[CRITICAL] ESC13  Issuance policy linked to a security group (msDS-OIDToGroupLink)
  Object      : Lab high assurance
  What        : Issuance policy links a client-auth template to privileged group 'Smartcard-Admins'; enrolling grants that group's rights.
  Evidence    :
                - linked_group: Smartcard-Admins   linked_group_sid: S-1-5-21-...-1119
                - linked_group_is_privileged: True   linked_group_is_universal: True   linked_group_direct_members: 0
                - enrollable_templates: [Lab-ESC13]
  ...

[INFO] ESC9  Template suppresses the SID security extension
  Object      : Lab-ESC9
  Base rating : CRITICAL (live on any DC) -> graded INFO
  Grading     : Mitigated by the current Full-Enforcement posture; exploitable only if a DC is set to
                StrongCertificateBindingEnforcement = 1/0, or combined with ESC6. NOTE: enforcement could not be
                read with these credentials ... confirm on every DC.
```

Note the ESC9 line: the raw template *is* an ESC9 template, but on a Full-Enforcement domain controller it is not exploitable on its own, so it is graded **INFO** with the reason stated - instead of a misleading "critical".

## Enforcement-aware grading, and why it matters in 2026

Two registry values decide whether a whole family of certificate attacks still works:

- **KDC** - `HKLM\SYSTEM\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement`: `0` Disabled, `1` Compatibility, `2` Full Enforcement. **Absent on a current build means Full Enforcement.**
- **Schannel** - `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\CertificateMappingMethods`: a bitfield where `0x4` is the dangerous UPN method and `0x18` is the modern secure pair. **Absent means the secure default.**

`adcs-audit` attempts to read both over the remote registry. If it reads a weakened value, the UPN/weak-mapping paths are graded **critical** and the weakened value is itself reported **high**. If the values are absent or unreadable, it assumes the December 2026 Full-Enforcement default, grades the weak-mapping paths as **conditional/mitigated (INFO)**, and prints a one-line note telling you to confirm on the DC. The paths that do not rely on a weak mapping are always graded on their real impact, regardless of enforcement. This is the difference between a report that says "you have 17 criticals" and one that says "you have 6 live criticals and 3 things that are only dangerous if you roll back enforcement" - the second is actionable.

## Output formats

- **Console** - grouped by severity (critical first), colored on a TTY. The default.
- **`--json [PATH]`** - a stable schema with `enforcement`, `summary`, `collection_notes` and a `findings` array (each finding's full evidence/remediation/detection). Writes to `PATH`, or to stdout if `PATH` is omitted.
- **`--markdown [PATH]`** - a report suitable for a ticket or wiki.
- **Exit code** - `1` when any critical finding is present, `0` otherwise, `2` on an operational error.

## Test mode / exploitation playbook

> **Authorized testing only.** Test mode prints the commands that *reproduce and exploit* the findings - they request certificates, rewrite directory attributes, and can grant domain-wide privileges. Run those commands only against systems you are explicitly authorized to test, within the scope and rules of engagement of a written agreement. `adcs-audit` itself stays **read-only** in every mode: `--test` only *prints* the commands, it never enrolls, requests, relays, writes, or runs Certipy for you.

Audit mode is the default and is unchanged. When a customer asks you to *demonstrate* a path rather than just report it, add `--test` (alias `--exploit-plan`). For every finding the auditor produced, the tool appends an **Exploitation plan** block: the exact operator command sequence - with this environment's real CA name/host, template, target principal, domain SID and OID link already filled in - so you can copy-paste it during the engagement.

```bash
# Linux pentest box: audit + per-finding playbook straight into the customer report
adcs-audit -u alice@corp.test -p 'Summer2025!' -dc-ip 172.16.155.10 --test --markdown engagement.md

# Machine-readable: each finding gains an "exploit_plan" object
adcs-audit -u alice@corp.test -p '...' -dc-ip 172.16.155.10 --test --json plans.json
```

On Windows (admin workstation), the same flag works; where Certify (the SpecterOps C# tool) is the standard choice for a path - the enrollment flows (ESC1/ESC2/ESC3) and request-SAN injection - each plan lists the `Certify.exe` equivalent alongside Certipy.

What the plans do and do not fill in:

- **Filled from the finding/environment:** CA common name and host, template name, the vulnerable principals, the target's example SID (the domain SID this run read, + the Administrator RID `500`), the linked group for ESC13, the DC IP, and the enforcement posture.
- **Documented placeholders** (listed once at the top of the output) for values that depend on the account *you* control: `<attacker-user>` / `<attacker-password>` (your enrolling account), `<victim-account>` (an account you can rewrite), `<target-sam>` / `<target-upn>`, `<request-id>`, output file names, etc. The tool never invents a SID or UPN it does not actually hold.
- **Enforcement-aware and honest:** a path the grader downgraded - e.g. ESC9 at INFO on a Full-Enforcement DC - is marked `CONDITIONAL`, with the precondition it needs (a weakened DC, or the ESC6 combination) and a note that it is *expected to fail* on the audited posture. Paths with no attack (the enforcement baseline, ESC12's host/HSM case, an unreachable ESC8 surface, an ESC2/3 target template) are marked `NO ATTACK` with the reason.

**Command provenance.** The Certipy commands target **Certipy 5.1.0** and were validated against its argument surface (5.1.0 differs from 4.x - for example `certipy template`/`account` do not take `-ca`, so those steps use the `-u/-p/-dc-ip` LDAP form). Certify command syntax follows SpecterOps' published documentation and is flagged in the output as version-dependent (verify against your build). A short `certipy find … -vulnerable` line and the authorized-use disclaimer head every test-mode report.

## Limitations and scope

- **Enforcement visibility.** A low-privileged user usually cannot read the KDC/SCHANNEL registry keys remotely (they are not in the AD CS remote-registry AllowedPaths). When that read is denied the tool assumes Full Enforcement and says so; confirm on the DC. CA policy/interface flags *are* usually readable, because AD CS adds the `CertSvc` key to the AllowedPaths.
- **ESC8** is detected as HTTP/HTTPS `/certsrv/` reachability. Whether Extended Protection for Authentication (channel binding / EPA) is enforced cannot be confirmed by a read-only probe, so EPA is reported as "verify manually".
- **ESC12** (a CA storing its key in a vulnerable YubiHSM, exploited from a local shell) is a host/HSM issue, not a directory misconfiguration, and is not remotely detectable. It is included only as a scope note for catalog completeness.
- **ESC15** is a patch-level finding first (CVE-2024-49019, fixed Nov 2024). The tool reads only the template shape (schema v1 + enrollee-supplies-subject) and flags it as a *candidate*; a patched CA strips the injected policies, so confirm the CA is current.
- **ESC14** on a hardened DC is as much an access-control question (who may write `altSecurityIdentities`) as a mapping-string question; the tool flags weak mapping *values* it can read and notes the write-access angle for manual review.
- When a container, CA, or registry key cannot be read, that gap is listed in the report's collection notes rather than silently skipped.

## Safety

`adcs-audit` only binds to LDAP and reads. It issues no certificate requests, performs no coercion or relaying, forges nothing, and makes no directory or registry writes. There is no flag that changes that. It is designed to be run against production directories by blue teams and auditors.

## Credits and references

The escalation catalog this tool is built on is the work of the wider research community:

- Will Schroeder & Lee Christensen - *Certified Pre-Owned: Abusing Active Directory Certificate Services* (SpecterOps, 2021), which defined ESC1-ESC8.
- Oliver Lyak - the **Certipy** project, which turned the catalog into a single tool and informed the LDAP/RRP enumeration approach here. `adcs-audit` is an original, defensive, read-only implementation, not a fork.
- Microsoft **KB5014754** - certificate-based authentication changes on Windows domain controllers (the SID security extension and `StrongCertificateBindingEnforcement`).
- **CVE-2022-26923** (Certifried, Oliver Lyak) - the vulnerability that motivated strong binding.
- **CVE-2024-49019** (EKUwu, Justin Bollinger / TrustedSec) - the ESC15 application-policy injection.
- SpecterOps - *From DA to EA with ESC5*; and the ESC17 research (NeffIsBack / DigiTrace, 2026).

This project is the companion tool to the research article *"AD CS, Certificate by Certificate"*, whose catalog and enforcement analysis are its specification.

## License

MIT - see [LICENSE](LICENSE).
