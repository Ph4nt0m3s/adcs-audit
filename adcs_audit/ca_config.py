"""
Remote-registry (MS-RRP) reads: CA policy/interface flags and the domain
controller's strong-binding enforcement.

Two very different trust pictures:
  * The CA's HKLM\\SYSTEM\\...\\CertSvc\\Configuration key is in the remote-registry
    AllowedPaths that AD CS installs, so a plain enrollee can usually read EditFlags,
    InterfaceFlags, DisableExtensionList and the CA Security descriptor. That is how
    ESC6 / ESC11 / ESC16 / ESC7 are graded.
  * The KDC and SCHANNEL keys are NOT in AllowedPaths, so a low-privileged user is
    normally denied. We attempt the read and, on failure, degrade gracefully: the
    report then states the enforcement could not be confirmed and must be verified on
    the DC, assuming the Dec 2026 Full-Enforcement default in the meantime.

Everything here is read-only (RegOpenKey / RegQueryValue only).
"""

from __future__ import annotations

import logging
import time
from typing import List, Optional, Tuple

from impacket.dcerpc.v5 import rpcrt, rrp, transport

from .ldap_client import Credentials
from .security import SecurityDescriptor

log = logging.getLogger("adcs-audit")

CERTSVC_CONFIG = "SYSTEM\\CurrentControlSet\\Services\\CertSvc\\Configuration"
KDC_KEY = "SYSTEM\\CurrentControlSet\\Services\\Kdc"
SCHANNEL_KEY = "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL"


class RemoteRegistry:
    """Thin wrapper around an MS-RRP (winreg) connection over SMB."""

    def __init__(self, target_ip: str, remote_name: str, creds: Credentials, dc_ip: str, timeout: int = 10):
        self.target_ip = target_ip
        self.remote_name = remote_name
        self.creds = creds
        self.dc_ip = dc_ip
        self.timeout = timeout
        self.dce = None
        self.hklm = None

    def connect(self) -> bool:
        binding = f"ncacn_np:{self.target_ip}[\\pipe\\winreg]"
        rpctransport = transport.DCERPCTransportFactory(binding)
        rpctransport.setRemoteHost(self.target_ip)
        rpctransport.setRemoteName(self.remote_name or self.target_ip)
        rpctransport.set_connect_timeout(self.timeout)
        if hasattr(rpctransport, "set_credentials"):
            rpctransport.set_credentials(
                self.creds.username,
                self.creds.password or "",
                self.creds.domain,
                self.creds.lmhash if self.creds.nthash else "",
                self.creds.nthash or "",
            )
        rpctransport.set_kerberos(self.creds.use_kerberos, kdcHost=self.dc_ip)

        dce = rpctransport.get_dce_rpc()
        dce.set_auth_level(rpcrt.RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        if self.creds.use_kerberos:
            dce.set_auth_type(rpcrt.RPC_C_AUTHN_GSS_NEGOTIATE)

        last = None
        for _ in range(3):
            try:
                dce.connect()
                dce.bind(rrp.MSRPC_UUID_RRP)
                self.dce = dce
                self.hklm = rrp.hOpenLocalMachine(dce)["phKey"]
                log.debug("RRP connected to %s (%s)", self.remote_name, self.target_ip)
                return True
            except Exception as exc:  # noqa: BLE001
                last = exc
                if "STATUS_PIPE_NOT_AVAILABLE" in str(exc):
                    time.sleep(1)
                    continue
                break
        log.warning("RRP connect to %s failed: %s", self.target_ip, last)
        return False

    def close(self) -> None:
        if self.dce is not None:
            try:
                self.dce.disconnect()
            except Exception:  # noqa: BLE001
                pass

    # -- primitive reads ----------------------------------------------------

    def _open(self, path: str):
        return rrp.hBaseRegOpenKey(self.dce, self.hklm, path)["phkResult"]

    def _query(self, hkey, value):
        """Return the value, None if the value is absent, raises on access denied."""
        try:
            _, data = rrp.hBaseRegQueryValue(self.dce, hkey, value)
            return data
        except Exception as exc:  # noqa: BLE001
            if "ERROR_FILE_NOT_FOUND" in str(exc):
                return None
            raise

    # -- CA configuration ---------------------------------------------------

    def read_ca_config(self, ca_name: str) -> Optional[dict]:
        """Read EditFlags / RequestDisposition / DisableExtensionList / InterfaceFlags
        / Security for a CA. Returns a dict or None if the key is unreadable."""
        try:
            policy_modules = self._open(f"{CERTSVC_CONFIG}\\{ca_name}\\PolicyModules")
            active = self._query(policy_modules, "Active")
            active = (active or "CertificateAuthority_MicrosoftDefault.Policy").strip("\x00")

            policy = self._open(f"{CERTSVC_CONFIG}\\{ca_name}\\PolicyModules\\{active}")
            edit_flags = self._query(policy, "EditFlags")
            request_disposition = self._query(policy, "RequestDisposition")
            disable_ext = self._query(policy, "DisableExtensionList")

            cfg = self._open(f"{CERTSVC_CONFIG}\\{ca_name}")
            interface_flags = self._query(cfg, "InterfaceFlags")
            security_raw = self._query(cfg, "Security")

            sec = None
            if isinstance(security_raw, bytes):
                try:
                    sec = SecurityDescriptor(security_raw)
                except Exception:  # noqa: BLE001
                    sec = None

            if isinstance(disable_ext, str):
                disable_list = [x for x in disable_ext.strip("\x00").split("\x00") if x]
            else:
                disable_list = []

            return {
                "active_policy": active,
                "edit_flags": int(edit_flags) if isinstance(edit_flags, int) else 0,
                "request_disposition": int(request_disposition) if isinstance(request_disposition, int) else 0,
                "disable_extension_list": disable_list,
                "interface_flags": int(interface_flags) if isinstance(interface_flags, int) else 0,
                "security": sec,
            }
        except Exception as exc:  # noqa: BLE001
            log.warning("Could not read CA config for %r over RRP: %s", ca_name, exc)
            return None

    # -- KDC / Schannel enforcement ----------------------------------------

    def read_enforcement(self) -> Tuple[Optional[int], Optional[int], List[str]]:
        """Return (StrongCertificateBindingEnforcement, CertificateMappingMethods,
        notes). A None value means the specific value could not be read; the notes
        explain why (absent vs denied)."""
        notes: List[str] = []
        sbe = None
        cmm = None

        try:
            kdc = self._open(KDC_KEY)
            val = self._query(kdc, "StrongCertificateBindingEnforcement")
            if val is None:
                notes.append("Kdc\\StrongCertificateBindingEnforcement is ABSENT (Dec 2026 default = Full Enforcement).")
            else:
                sbe = int(val)
        except Exception as exc:  # noqa: BLE001
            notes.append(f"Could not read Kdc\\StrongCertificateBindingEnforcement ({exc.__class__.__name__}); verify on the DC.")

        try:
            sch = self._open(SCHANNEL_KEY)
            val = self._query(sch, "CertificateMappingMethods")
            if val is None:
                notes.append("SCHANNEL\\CertificateMappingMethods is ABSENT (secure 0x18 default).")
            else:
                cmm = int(val)
        except Exception as exc:  # noqa: BLE001
            notes.append(f"Could not read SCHANNEL\\CertificateMappingMethods ({exc.__class__.__name__}); verify on the DC.")

        return sbe, cmm, notes
