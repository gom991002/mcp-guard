from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RegisteredTool:
    name: str
    description: str
    input_schema: dict[str, Any]
    schema_hash: str | None


@dataclass(frozen=True)
class RegisteredServer:
    name: str
    namespace: str
    transport: str
    url: str
    enabled: bool
    source: str
    tools: tuple[RegisteredTool, ...]
    # Optional official MCP Registry identity of a remote-only server (stage 1).
    registry_name: str = ""
    registry_version: str = ""


@dataclass(frozen=True)
class ServerRegistryConfig:
    allowed_origins: frozenset[str]
    servers: tuple[RegisteredServer, ...]

    def enabled_servers(self) -> tuple[RegisteredServer, ...]:
        return tuple(server for server in self.servers if server.enabled)

