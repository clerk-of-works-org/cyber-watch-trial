"""Database schema and migrations."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from cyber_watch.models import Item
from cyber_watch.store import MIGRATIONS, Store

# The schema cyber_watch.py 3.x created, without PRAGMA user_version
LEGACY_SCHEMA = """
CREATE TABLE seen (id TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE stories (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, title TEXT, link TEXT, body TEXT,
  cves TEXT, tokens TEXT, sources TEXT, base INTEGER, uk INTEGER, pub INTEGER,
  kev INTEGER, status TEXT, kind TEXT DEFAULT '', dep TEXT DEFAULT '', names TEXT DEFAULT '');
CREATE TABLE social (
  id TEXT PRIMARY KEY, ts INTEGER, dep TEXT, src TEXT, link TEXT, text TEXT, uk INTEGER);
CREATE TABLE runs (
  ts INTEGER, items INTEGER, news_ok INTEGER, news_total INTEGER, alerts INTEGER, digest INTEGER);
"""


def test_new_database_is_at_the_latest_version(tmp_path: Path) -> None:
    store = Store(tmp_path / "new.db")
    assert store.schema_version == len(MIGRATIONS)
    assert store.is_empty()


def test_legacy_database_is_upgraded_in_place(tmp_path: Path) -> None:
    path = tmp_path / "seen.db"
    con = sqlite3.connect(path)
    con.executescript(LEGACY_SCHEMA)
    con.execute("INSERT INTO seen VALUES ('kev:CVE-2024-1', 1)")
    con.execute(
        "INSERT INTO stories (ts,title,link,body,cves,tokens,sources,base,uk,pub,kev,status,"
        "kind,dep,names) VALUES (1000,'Azure outage','https://x','','','',?,8,1,0,0,'alerted',"
        "'resilience','azure','')",
        (json.dumps(["Azure status", "Social reports"]),),
    )
    con.commit()
    con.close()

    store = Store(path)
    assert store.schema_version == len(MIGRATIONS)
    assert not store.is_empty()  # existing state is kept, so no new baseline floods
    story = store.story(1)
    assert story.created == 1000
    assert story.alerted_at == 1000
    assert story.alert_sources == 2  # no "escalating" notice for already-alerted stories
    assert not story.escalated


def test_very_old_database_gains_missing_columns(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(
        LEGACY_SCHEMA.replace(
            ", kind TEXT DEFAULT '', dep TEXT DEFAULT '', names TEXT DEFAULT ''", ""
        )
    )
    con.close()
    store = Store(path)
    cols = {r["name"] for r in store.con.execute("PRAGMA table_info(stories)")}
    assert {"kind", "dep", "names", "created", "resolved_at"} <= cols


def test_migrations_are_idempotent(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    Store(path).close()
    Store(path).close()  # reopening must not re-run steps


def test_story_round_trip_and_merge(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.db")
    item = Item(
        source="BleepingComputer",
        title="Fortinet flaw CVE-2026-1",
        link="https://a",
        body="body",
        score=7,
    )
    sid = store.add_story(item, 100, {"CVE-2026-1"}, {"fortinet"}, {"fortinet"})
    other = Item(
        source="The Record", title="Fortinet bug", link="https://b", body="", score=9, uk=True
    )
    store.merge_into(store.story(sid), other, 200, {"CVE-2026-2"})
    story = store.story(sid)
    assert story.sources == ["BleepingComputer", "The Record"]
    assert story.base == 9
    assert story.uk
    assert story.cves == {"CVE-2026-1", "CVE-2026-2"}
    assert story.ts == 100  # only outages move forward in time when merged
    assert story.effective == 10


def test_prune_keeps_kev_history(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.db")
    store.mark_seen("kev:CVE-2020-1", 0)
    store.mark_seen("news:old", 0)
    store.prune(100 * 86400)
    assert not store.mark_seen("kev:CVE-2020-1", 1)
    assert store.mark_seen("news:old", 1)
