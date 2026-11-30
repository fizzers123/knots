"""Engines for apps and tools. The credentials never appear in logs or reprs."""

from sqlalchemy import Engine, create_engine
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from vibesoar_db.settings import DbSettings, sqlalchemy_url


def sync_engine(url: str | None = None) -> Engine:
    raw = url if url is not None else DbSettings().database_url.get_secret_value()
    return create_engine(sqlalchemy_url(raw), pool_pre_ping=True, hide_parameters=True)


def async_engine(url: str | None = None) -> AsyncEngine:
    raw = url if url is not None else DbSettings().database_url.get_secret_value()
    return create_async_engine(sqlalchemy_url(raw), pool_pre_ping=True, hide_parameters=True)
