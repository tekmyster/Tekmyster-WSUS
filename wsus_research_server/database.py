from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.exc import IntegrityError

INTEGRITY_ERRORS = (sqlite3.IntegrityError, IntegrityError)

_GENERATED_ID_TABLES = {
    "approval_history",
    "approval_templates",
    "automatic_approval_rules",
    "approvals",
    "audit_events",
    "capture_sessions",
    "captures",
    "client_group_memberships",
    "client_identifiers",
    "client_identity_actions",
    "client_policy_observations",
    "client_policy_observation_imports",
    "client_tags",
    "clients",
    "compliance_exceptions",
    "compliance_snapshots",
    "directory_computers",
    "directory_groups",
    "directory_sync_runs",
    "deployment_action_requests",
    "deployment_attempts",
    "deployment_targets",
    "deployments",
    "admin_scope_assignments",
    "auth_directory_sessions",
    "client_onboarding_plans",
    "effective_policy_values",
    "evidence_records",
    "experiments",
    "group_policy_drift",
    "group_policy_change_transactions",
    "group_policy_action_requests",
    "group_policy_imports",
    "group_policy_links",
    "group_policy_settings",
    "host_update_states",
    "imported_bundles",
    "jobs",
    "metadata",
    "replay_runs",
    "replay_scenarios",
    "remediation_items",
    "reports",
    "report_exports",
    "report_schedules",
    "request_logs",
    "saved_views",
    "service_errors",
    "synchronization_runs",
    "test_groups",
    "traffic_events",
    "update_content_files",
}


class CompatRow(Mapping[str, Any]):
    def __init__(self, values: Mapping[str, Any]):
        self._values = dict(values)
        self._ordered = tuple(self._values.values())

    def __getitem__(self, key: str | int) -> Any:
        if isinstance(key, int):
            return self._ordered[key]
        return self._values[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._values)

    def __len__(self) -> int:
        return len(self._values)


class BufferedResult:
    def __init__(
        self,
        rows: Sequence[Mapping[str, Any]],
        rowcount: int,
        lastrowid: int | None = None,
    ):
        self._rows = [CompatRow(row) for row in rows]
        self._offset = 0
        self.rowcount = rowcount
        self.lastrowid = lastrowid

    def fetchone(self) -> Any:
        if self._offset >= len(self._rows):
            return None
        row = self._rows[self._offset]
        self._offset += 1
        return row

    def fetchall(self) -> list[CompatRow]:
        rows = self._rows[self._offset :]
        self._offset = len(self._rows)
        return rows


class DatabaseConnection:
    """Small DB-API compatibility boundary backed by SQLAlchemy 2.x."""

    def __init__(self, database: str):
        self.url = _database_url(database)
        self.backend = make_url(self.url).get_backend_name()
        options: dict[str, Any] = {"pool_pre_ping": True}
        if self.backend == "sqlite":
            options["connect_args"] = {"check_same_thread": False, "timeout": 5}
        else:
            options.update({"pool_size": 5, "max_overflow": 10, "pool_recycle": 1800})
        self.engine = create_engine(self.url, **options)
        if self.backend == "sqlite":
            event.listen(self.engine, "connect", _configure_sqlite)
        self._connection: Connection | None = None
        self._transaction: Any = None

    def __enter__(self) -> DatabaseConnection:
        if self._connection is not None:
            raise RuntimeError("nested database transactions are not supported")
        self._connection = self.engine.connect()
        self._transaction = self._connection.begin()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        assert self._connection is not None
        try:
            if exc_type is None:
                self._transaction.commit()
            else:
                self._transaction.rollback()
        finally:
            self._connection.close()
            self._connection = None
            self._transaction = None

    def execute(self, statement: str, parameters: Sequence[Any] = ()) -> BufferedResult:
        sql = _translate_sql(statement, self.backend)
        sql, bound = _bind_qmark(sql, parameters)
        connection = self._connection
        owns_connection = connection is None
        if connection is None:
            connection = self.engine.connect()
        transaction = connection.begin() if owns_connection else None
        try:
            wants_insert_id = self.backend == "postgresql" and _returns_generated_id(sql)
            if wants_insert_id:
                sql = f"{sql.rstrip().rstrip(';')} RETURNING id"
            result = connection.execute(text(sql), bound)
            rows = [dict(row) for row in result.mappings()] if result.returns_rows else []
            rowcount = len(rows) if wants_insert_id else result.rowcount
            lastrowid: int | None = None
            if wants_insert_id and rows:
                try:
                    lastrowid = int(rows[0]["id"])
                except (KeyError, TypeError, ValueError):
                    lastrowid = None
            elif self.backend == "sqlite":
                value = getattr(result, "lastrowid", None)
                lastrowid = int(value) if value is not None else None
            if transaction is not None:
                transaction.commit()
            return BufferedResult(rows, rowcount, lastrowid)
        except Exception:
            if transaction is not None:
                transaction.rollback()
            raise
        finally:
            if owns_connection:
                connection.close()

    def executescript(self, script: str) -> None:
        for statement in _split_statements(script):
            self.execute(statement)

    def column_names(self, table: str) -> set[str]:
        target = self._connection if self._connection is not None else self.engine
        return {str(column["name"]) for column in inspect(target).get_columns(table)}

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None
            self._transaction = None
        self.engine.dispose()

    def sanitized_identity(self) -> str:
        url = make_url(self.url)
        if self.backend == "sqlite":
            return str(url.database)
        host = url.host or "localhost"
        port = f":{url.port}" if url.port else ""
        database = f"/{url.database}" if url.database else ""
        return f"{self.backend}://{host}{port}{database}"


def _database_url(database: str) -> str:
    if "://" in database:
        return database
    path = Path(database).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{path.as_posix()}"


def _configure_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute("PRAGMA busy_timeout = 5000")
    finally:
        cursor.close()


def _translate_sql(statement: str, backend: str) -> str:
    if backend != "postgresql":
        return statement
    sql = re.sub(r"\bINTEGER PRIMARY KEY AUTOINCREMENT\b", "BIGSERIAL PRIMARY KEY", statement)
    sql = re.sub(r"\bBLOB\b", "BYTEA", sql)
    sql = re.sub(r"\bLIKE\b", "ILIKE", sql)
    sql = re.sub(
        r"\bCURRENT_TIMESTAMP\b",
        "((CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::text)",
        sql,
    )
    return sql


def _returns_generated_id(statement: str) -> bool:
    match = re.match(r"\s*INSERT\s+INTO\s+([A-Za-z_][A-Za-z0-9_]*)", statement, re.I)
    return bool(
        match
        and match.group(1).lower() in _GENERATED_ID_TABLES
        and "RETURNING " not in statement.upper()
    )


def _bind_qmark(statement: str, parameters: Sequence[Any]) -> tuple[str, dict[str, Any]]:
    output: list[str] = []
    bound: dict[str, Any] = {}
    index = 0
    quote: str | None = None
    position = 0
    while position < len(statement):
        character = statement[position]
        if quote:
            output.append(character)
            if character == quote:
                if position + 1 < len(statement) and statement[position + 1] == quote:
                    output.append(statement[position + 1])
                    position += 1
                else:
                    quote = None
        elif character in {"'", '"'}:
            quote = character
            output.append(character)
        elif character == "?":
            if index >= len(parameters):
                raise ValueError("SQL placeholder count exceeds parameter count")
            name = f"p{index}"
            output.append(f":{name}")
            bound[name] = parameters[index]
            index += 1
        else:
            output.append(character)
        position += 1
    if index != len(parameters):
        raise ValueError("SQL parameter count exceeds placeholder count")
    return "".join(output), bound


def _split_statements(script: str) -> list[str]:
    statements: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for character in script:
        if quote:
            current.append(character)
            if character == quote:
                quote = None
        elif character in {"'", '"'}:
            quote = character
            current.append(character)
        elif character == ";":
            statement = "".join(current).strip()
            if statement:
                statements.append(statement)
            current = []
        else:
            current.append(character)
    statement = "".join(current).strip()
    if statement:
        statements.append(statement)
    return statements
