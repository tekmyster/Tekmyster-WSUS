from __future__ import annotations

import base64
import ctypes
import json
import os
from ctypes import wintypes
from pathlib import Path
from typing import Any

DIRECTORY_CONFIG_FIELDS = (
    "directory_enabled",
    "directory_url",
    "directory_domain",
    "directory_base_dn",
    "directory_bind_dn",
    "directory_validate_tls",
    "directory_ca_file",
    "directory_computer_search_base",
    "directory_user_search_base",
    "directory_group_search_base",
    "directory_sync_interval_minutes",
    "directory_group_role_mappings",
    "directory_session_minutes",
)


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _blob(value: bytes) -> tuple[_DataBlob, Any]:
    buffer = ctypes.create_string_buffer(value)
    return _DataBlob(len(value), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte))), buffer


def protect_secret(value: str) -> str:
    if os.name != "nt":
        raise RuntimeError("directory secret persistence requires Windows DPAPI")
    source, source_buffer = _blob(value.encode("utf-8"))
    output = _DataBlob()
    crypt32 = ctypes.windll.crypt32
    if not crypt32.CryptProtectData(
        ctypes.byref(source),
        "WSUS Research Directory Bind Secret",
        None,
        None,
        None,
        0x01,
        ctypes.byref(output),
    ):
        raise ctypes.WinError()
    try:
        protected = ctypes.string_at(output.pbData, output.cbData)
        return base64.b64encode(protected).decode("ascii")
    finally:
        ctypes.windll.kernel32.LocalFree(output.pbData)
        del source_buffer


def unprotect_secret(value: str) -> str:
    if os.name != "nt":
        raise RuntimeError("directory secret persistence requires Windows DPAPI")
    source, source_buffer = _blob(base64.b64decode(value, validate=True))
    output = _DataBlob()
    crypt32 = ctypes.windll.crypt32
    if not crypt32.CryptUnprotectData(
        ctypes.byref(source), None, None, None, None, 0x01, ctypes.byref(output)
    ):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(output.pbData, output.cbData).decode("utf-8")
    finally:
        ctypes.windll.kernel32.LocalFree(output.pbData)
        del source_buffer


def load_directory_config(path: str | Path) -> dict[str, Any]:
    config_path = Path(path)
    if not config_path.exists():
        return {}
    payload = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("directory settings file must contain a JSON object")
    result = {key: payload[key] for key in DIRECTORY_CONFIG_FIELDS if key in payload}
    if "directory_group_role_mappings" in result:
        result["directory_group_role_mappings"] = tuple(
            str(item) for item in result["directory_group_role_mappings"]
        )
    protected = payload.get("directory_bind_password_protected")
    if protected:
        result["directory_bind_password"] = unprotect_secret(str(protected))
    return result


def save_directory_config(path: str | Path, settings: Any) -> None:
    config_path = Path(path)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {key: getattr(settings, key) for key in DIRECTORY_CONFIG_FIELDS}
    payload["directory_group_role_mappings"] = list(settings.directory_group_role_mappings)
    if settings.directory_bind_password:
        payload["directory_bind_password_protected"] = protect_secret(
            settings.directory_bind_password
        )
    temporary = config_path.with_suffix(config_path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, config_path)
