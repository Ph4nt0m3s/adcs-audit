"""
Command-line interface for adcs-audit.

Read-only by construction: it only binds, searches and reads the registry. It never
enrolls, requests a certificate, exploits, or writes to the directory or the CA.
"""

from __future__ import annotations

import argparse
import logging
import sys
from typing import Optional

from . import __version__
from .audit import Auditor
from .ldap_client import Credentials, LdapError
from .report import build_json, has_critical, render_console, render_json, render_markdown

BANNER = (
    "adcs-audit is READ-ONLY: it audits AD CS for ESC1-ESC17 and never enrolls, "
    "requests certificates, exploits, or writes to the directory or CA. Safe to run in production."
)


def _parse_identity(user: str, domain: Optional[str]) -> tuple[str, str]:
    if user and "@" in user and not domain:
        name, dom = user.rsplit("@", 1)
        return name, dom
    if user and "\\" in user and not domain:
        dom, name = user.split("\\", 1)
        return name, dom
    return user, (domain or "")


def _parse_hashes(hashes: Optional[str]) -> tuple[Optional[str], str]:
    if not hashes:
        return None, "aad3b435b51404eeaad3b435b51404ee"
    if ":" in hashes:
        lm, nt = hashes.split(":", 1)
        return (nt or None), (lm or "aad3b435b51404eeaad3b435b51404ee")
    return hashes, "aad3b435b51404eeaad3b435b51404ee"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="adcs-audit",
        description="Read-only, enforcement-aware auditor for the AD CS ESC1-ESC17 escalation paths.",
        epilog=BANNER,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    auth = p.add_argument_group("authentication")
    auth.add_argument("-u", "--user", default="", help="username, or user@domain / DOMAIN\\user")
    auth.add_argument("-p", "--password", default=None, help="password")
    auth.add_argument("-d", "--domain", default=None, help="domain (FQDN), if not given in -u")
    auth.add_argument("-hashes", dest="hashes", default=None, help="NTLM hash as LMHASH:NTHASH or :NTHASH (pass-the-hash)")
    auth.add_argument("-k", "--kerberos", action="store_true", help="use Kerberos (reads KRB5CCNAME / integrated)")

    tgt = p.add_argument_group("target")
    tgt.add_argument("-dc-ip", dest="dc_ip", required=True, help="domain controller IP")
    tgt.add_argument("-dc-host", dest="dc_host", default=None, help="DC FQDN (for Kerberos SPNs; defaults to -dc-ip)")
    tgt.add_argument("-sid", dest="sid", default=None, help="explicit SID of the auditing principal (if lookup fails)")
    tgt.add_argument("-ldap-scheme", dest="scheme", choices=["auto", "ldap", "ldaps"], default="auto", help="LDAP transport (default auto: LDAPS first)")
    tgt.add_argument("-timeout", dest="timeout", type=int, default=10, help="network timeout in seconds (default 10)")

    scope = p.add_argument_group("scope")
    scope.add_argument("--no-rrp", action="store_true", help="skip remote-registry reads (CA flags + DC enforcement)")
    scope.add_argument("--no-web", action="store_true", help="skip the ESC8 web-enrollment HTTP probe")

    out = p.add_argument_group("output")
    out.add_argument("--json", nargs="?", const="-", metavar="PATH", help="write JSON (to PATH, or stdout if PATH omitted)")
    out.add_argument("--markdown", nargs="?", const="-", metavar="PATH", help="write Markdown (to PATH, or stdout if PATH omitted)")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    out.add_argument("--force-color", action="store_true", help="force ANSI colors even when not a TTY")
    out.add_argument(
        "--test", "--exploit-plan", dest="test_mode", action="store_true",
        help="TEST MODE (authorized engagements): also print a per-finding exploitation "
             "playbook of the exact Certipy/Certify commands to reproduce each finding. "
             "Still read-only - it only PRINTS commands; it never runs an attack.",
    )

    p.add_argument("-v", "--verbose", action="count", default=0, help="-v info, -vv debug")
    p.add_argument("--version", action="version", version=f"adcs-audit {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    level = logging.WARNING
    if args.verbose == 1:
        level = logging.INFO
    elif args.verbose >= 2:
        level = logging.DEBUG
    logging.basicConfig(level=level, format="[%(levelname)s] %(message)s", stream=sys.stderr)

    username, domain = _parse_identity(args.user, args.domain)
    nthash, lmhash = _parse_hashes(args.hashes)
    creds = Credentials(
        username=username,
        domain=domain,
        password=args.password,
        nthash=nthash,
        lmhash=lmhash,
        use_kerberos=args.kerberos,
    )
    if not creds.use_kerberos and not creds.password and not creds.nthash and not username:
        logging.info("No credentials supplied; attempting integrated/current-user authentication.")

    auditor = Auditor(
        dc_ip=args.dc_ip,
        creds=creds,
        dc_host=args.dc_host,
        scheme=args.scheme,
        timeout=args.timeout,
        do_rrp=not args.no_rrp,
        do_web=not args.no_web,
        explicit_sid=args.sid,
    )

    try:
        findings, ctx = auditor.run()
    except LdapError as exc:
        logging.error("LDAP connection failed: %s", exc)
        return 2
    except Exception as exc:  # noqa: BLE001
        logging.error("Audit failed: %s", exc)
        if args.verbose >= 2:
            raise
        return 2

    # Routing: if JSON or Markdown is sent to stdout it owns stdout; otherwise print
    # the human console report.
    json_stdout = args.json == "-"
    md_stdout = args.markdown == "-"

    tm = dict(test_mode=args.test_mode, dc_ip=args.dc_ip, dc_host=args.dc_host)

    if args.json and args.json != "-":
        with open(args.json, "w", encoding="utf-8") as fh:
            render_json(findings, ctx, fh, **tm)
        logging.info("Wrote JSON report to %s", args.json)
    if args.markdown and args.markdown != "-":
        with open(args.markdown, "w", encoding="utf-8") as fh:
            render_markdown(findings, ctx, fh, **tm)
        logging.info("Wrote Markdown report to %s", args.markdown)

    if json_stdout:
        render_json(findings, ctx, sys.stdout, **tm)
    elif md_stdout:
        render_markdown(findings, ctx, sys.stdout, **tm)
    else:
        render_console(
            findings, ctx, sys.stdout,
            force_color=args.force_color and not args.no_color,
            no_color=args.no_color,
            **tm,
        )

    return 1 if has_critical(findings) else 0


if __name__ == "__main__":
    sys.exit(main())
