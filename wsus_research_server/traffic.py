from __future__ import annotations

TRAFFIC_CLASSES = frozenset({"client", "administrative", "visitor", "system"})

WSUS_SOAP_PATHS = frozenset(
    {
        "/ClientWebService/client.asmx",
        "/SimpleAuthWebService/SimpleAuth.asmx",
        "/ServerSyncWebService/ServerSyncWebService.asmx",
        "/DssAuthWebService/DssAuthWebService.asmx",
        "/ReportingWebService/ReportingWebService.asmx",
    }
)


def classify_traffic(listener: str, path: str, user_agent: str | None = None) -> str:
    if listener == "admin" or path.startswith("/ui-api/"):
        return "administrative"
    if path in {"/health", "/api/v1/health", "/api/v1/ready", "/metrics"}:
        return "system"
    agent = (user_agent or "").casefold()
    if (
        path in WSUS_SOAP_PATHS
        or path.startswith("/Content/")
        or agent.startswith("windows-update-agent/")
        or agent.startswith("microsoft bits/")
    ):
        return "client"
    return "visitor"
