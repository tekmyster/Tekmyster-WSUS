from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from .config import Settings


class DirectoryError(RuntimeError):
    pass


class DirectoryAuthenticationError(DirectoryError):
    pass


@dataclass(frozen=True)
class DirectoryIdentity:
    subject: str
    display_name: str
    distinguished_name: str
    sam_account_name: str
    groups: frozenset[str]


class DirectoryProvider(Protocol):
    def authenticate(self, username: str, password: str) -> DirectoryIdentity: ...
    def inventory(self) -> dict[str, Any]: ...
    def search_users(self, search: str, limit: int = 25) -> list[dict[str, Any]]: ...


class DisabledDirectoryProvider:
    def authenticate(self, username: str, password: str) -> DirectoryIdentity:
        raise DirectoryAuthenticationError("Active Directory authentication is disabled")

    def inventory(self) -> dict[str, Any]:
        raise DirectoryError("Active Directory synchronization is disabled")

    def search_users(self, search: str, limit: int = 25) -> list[dict[str, Any]]:
        raise DirectoryError("Active Directory integration is disabled")


class LdapDirectoryProvider:
    """AD adapter whose credential arguments are never retained or logged."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def authenticate(self, username: str, password: str) -> DirectoryIdentity:
        if not self.settings.directory_enabled or self.settings.auth_mode != "ad":
            raise DirectoryAuthenticationError("Active Directory authentication is disabled")
        if not username.strip() or not password:
            raise DirectoryAuthenticationError("invalid directory credentials")
        ldap3 = _ldap3()
        search = self._service_connection()
        try:
            escaped = ldap3.utils.conv.escape_filter_chars(username.strip())
            search.search(
                self.settings.directory_user_search_base or self.settings.directory_base_dn,
                f"(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={escaped})(userPrincipalName={escaped})))",
                attributes=[
                    "displayName",
                    "sAMAccountName",
                    "distinguishedName",
                    "memberOf",
                    "objectSid",
                ],
                size_limit=2,
            )
            if len(search.entries) != 1:
                raise DirectoryAuthenticationError("invalid directory credentials")
            attrs = search.entries[0].entry_attributes_as_dict
            dn = _first(attrs.get("distinguishedName")) or str(search.entries[0].entry_dn)
            user = ldap3.Connection(
                self._server(), user=dn, password=password, auto_bind=True, raise_exceptions=True
            )
            user.unbind()
            sam = _first(attrs.get("sAMAccountName")) or username.strip()
            sid = _first(attrs.get("objectSid"))
            domain = self.settings.directory_domain or self.settings.directory_base_dn or "ad"
            return DirectoryIdentity(
                subject=f"ad:{domain.lower()}:{sid or sam.lower()}",
                display_name=_first(attrs.get("displayName")) or sam,
                distinguished_name=dn,
                sam_account_name=sam,
                groups=self._user_groups(search, dn, attrs),
            )
        except DirectoryAuthenticationError:
            raise
        except Exception as exc:
            raise DirectoryAuthenticationError("invalid directory credentials") from exc
        finally:
            search.unbind()

    def inventory(self) -> dict[str, Any]:
        if not self.settings.directory_enabled:
            raise DirectoryError("Active Directory synchronization is disabled")
        conn = self._service_connection()
        try:
            computers = []
            entries = conn.extend.standard.paged_search(
                self.settings.directory_computer_search_base or self.settings.directory_base_dn,
                "(&(objectCategory=computer)(objectClass=computer))",
                attributes=[
                    "objectGUID",
                    "objectSid",
                    "sAMAccountName",
                    "dNSHostName",
                    "distinguishedName",
                    "userAccountControl",
                    "operatingSystem",
                    "operatingSystemVersion",
                    "memberOf",
                    "ipHostNumber",
                ],
                paged_size=1000,
                generator=True,
            )
            for entry in entries:
                if entry.get("type") != "searchResEntry":
                    continue
                attrs = entry.get("attributes", {})
                uac = int(_first(attrs.get("userAccountControl")) or 0)
                computers.append(
                    {
                        "object_guid": _guid(attrs.get("objectGUID")),
                        "object_sid": _first(attrs.get("objectSid")),
                        "sam_account_name": _first(attrs.get("sAMAccountName")),
                        "dns_host_name": _first(attrs.get("dNSHostName")),
                        "distinguished_name": _first(attrs.get("distinguishedName"))
                        or str(entry.get("dn", "")),
                        "operating_system": _first(attrs.get("operatingSystem")),
                        "operating_system_version": _first(attrs.get("operatingSystemVersion")),
                        "enabled": not bool(uac & 0x2),
                        "group_dns": [str(item) for item in attrs.get("memberOf", ())],
                        "ip_address": _first(attrs.get("ipHostNumber")),
                        "raw": {key: _json_value(value) for key, value in attrs.items()},
                    }
                )
            groups = []
            group_entries = conn.extend.standard.paged_search(
                self.settings.directory_group_search_base or self.settings.directory_base_dn,
                "(objectCategory=group)",
                attributes=[
                    "objectGUID",
                    "objectSid",
                    "sAMAccountName",
                    "name",
                    "distinguishedName",
                    "groupType",
                ],
                paged_size=1000,
                generator=True,
            )
            for entry in group_entries:
                if entry.get("type") != "searchResEntry":
                    continue
                attrs = entry.get("attributes", {})
                dn = _first(attrs.get("distinguishedName")) or str(entry.get("dn", ""))
                groups.append(
                    {
                        "object_guid": _guid(attrs.get("objectGUID")),
                        "object_sid": _first(attrs.get("objectSid")),
                        "sam_account_name": _first(attrs.get("sAMAccountName")),
                        "name": _first(attrs.get("name")) or _rdn_name(dn),
                        "distinguished_name": dn,
                        "raw": {key: _json_value(value) for key, value in attrs.items()},
                    }
                )
            return {
                "computers": computers,
                "groups": groups,
            }
        except Exception as exc:
            raise DirectoryError("Active Directory inventory query failed") from exc
        finally:
            conn.unbind()

    def search_users(self, search: str, limit: int = 25) -> list[dict[str, Any]]:
        if not self.settings.directory_enabled:
            raise DirectoryError("Active Directory integration is disabled")
        query = search.strip()
        if len(query) < 2:
            raise DirectoryError("enter at least two characters to search Active Directory")
        ldap3 = _ldap3()
        conn = self._service_connection()
        try:
            escaped = ldap3.utils.conv.escape_filter_chars(query)
            conn.search(
                self.settings.directory_user_search_base or self.settings.directory_base_dn,
                "(&(objectCategory=person)(objectClass=user)"
                f"(|(sAMAccountName=*{escaped}*)(userPrincipalName=*{escaped}*)"
                f"(displayName=*{escaped}*)))",
                attributes=[
                    "displayName",
                    "sAMAccountName",
                    "userPrincipalName",
                    "distinguishedName",
                    "objectSid",
                    "userAccountControl",
                ],
                size_limit=max(1, min(int(limit), 100)),
            )
            domain = self.settings.directory_domain or self.settings.directory_base_dn or "ad"
            users = []
            for entry in conn.entries:
                attrs = entry.entry_attributes_as_dict
                sam = _first(attrs.get("sAMAccountName"))
                sid = _first(attrs.get("objectSid"))
                if not sam or not sid:
                    continue
                uac = int(_first(attrs.get("userAccountControl")) or 0)
                users.append(
                    {
                        "subject": f"ad:{domain.lower()}:{sid}",
                        "username": sam,
                        "user_principal_name": _first(attrs.get("userPrincipalName")),
                        "display_name": _first(attrs.get("displayName")) or sam,
                        "distinguished_name": _first(attrs.get("distinguishedName"))
                        or str(entry.entry_dn),
                        "enabled": not bool(uac & 0x2),
                    }
                )
            return sorted(users, key=lambda item: str(item["display_name"]).casefold())
        except DirectoryError:
            raise
        except Exception as exc:
            raise DirectoryError("Active Directory user search failed") from exc
        finally:
            conn.unbind()

    def _service_connection(self):
        ldap3 = _ldap3()
        if not self.settings.directory_bind_dn or not self.settings.directory_bind_password:
            raise DirectoryError("directory service credentials are not configured")
        try:
            return ldap3.Connection(
                self._server(),
                user=self.settings.directory_bind_dn,
                password=self.settings.directory_bind_password,
                auto_bind=True,
                raise_exceptions=True,
            )
        except Exception as exc:
            raise DirectoryError("directory service bind failed") from exc

    def _user_groups(self, conn: Any, user_dn: str, attrs: dict[str, Any]) -> frozenset[str]:
        groups = {str(item) for item in attrs.get("memberOf", ())}
        ldap3 = _ldap3()
        escaped_dn = ldap3.utils.conv.escape_filter_chars(user_dn)
        try:
            conn.search(
                self.settings.directory_group_search_base or self.settings.directory_base_dn,
                f"(&(objectCategory=group)(member:1.2.840.113556.1.4.1941:={escaped_dn}))",
                attributes=["distinguishedName", "objectSid"],
            )
            for entry in conn.entries:
                values = entry.entry_attributes_as_dict
                dn = _first(values.get("distinguishedName"))
                sid = _first(values.get("objectSid"))
                if dn:
                    groups.add(dn)
                if sid:
                    groups.add(sid)
        except Exception:
            # Direct memberOf values remain usable on directories that reject AD's nested rule.
            pass
        return frozenset(groups)

    def _server(self):
        ldap3 = _ldap3()
        parsed = urlsplit(self.settings.directory_url or "")
        validate = ssl.CERT_REQUIRED if self.settings.directory_validate_tls else ssl.CERT_NONE
        tls = ldap3.Tls(validate=validate, ca_certs_file=self.settings.directory_ca_file)
        return ldap3.Server(parsed.hostname, port=parsed.port or 636, use_ssl=True, tls=tls)


def build_directory_provider(settings: Settings) -> DirectoryProvider:
    return (
        LdapDirectoryProvider(settings)
        if settings.directory_enabled
        else DisabledDirectoryProvider()
    )


def _ldap3():
    try:
        import ldap3
    except ImportError as exc:
        raise DirectoryError("ldap3 is required for Active Directory integration") from exc
    return ldap3


def _first(value: Any) -> str | None:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    return str(value) if value not in (None, "") else None


def _guid(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if isinstance(value, bytes) and len(value) == 16:
        import uuid

        return str(uuid.UUID(bytes_le=value))
    return str(value or "")


def _json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value if isinstance(value, (str, int, float, bool)) or value is None else str(value)


def _rdn_name(dn: str) -> str:
    first = dn.split(",", 1)[0]
    return first.split("=", 1)[1] if "=" in first else first
