from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config

_migration_active = False


def migration_active() -> bool:
    return _migration_active


def upgrade_database(database_url: str) -> None:
    global _migration_active
    if _migration_active:
        return
    config = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    config.set_main_option(
        "script_location", str(Path(__file__).resolve().parent.parent / "migrations")
    )
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    _migration_active = True
    try:
        command.upgrade(config, "head")
    finally:
        _migration_active = False
