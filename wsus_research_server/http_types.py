from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, BinaryIO, Callable

if TYPE_CHECKING:
    from .auth import Principal
    from .services import Services


@dataclass
class RequestContext:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: bytes
    client_address: str
    services: Services
    correlation_id: str = ""
    incoming_correlation_id: str | None = None
    listener_kind: str = "wsus"
    principal: Principal | None = None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def actor(self) -> str:
        return self.principal.subject if self.principal else "unauthenticated"


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    stream: Callable[[BinaryIO], None] | None = None

    @classmethod
    def json(cls, payload: bytes, status: int = 200) -> "Response":
        return cls(status=status, body=payload, headers={"Content-Type": "application/json"})


Handler = Callable[[RequestContext], Response]
