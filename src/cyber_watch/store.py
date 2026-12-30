"""SQLite state: what has been seen, stories, social reports and run history.

The schema is versioned with PRAGMA user_version, so an existing seen.db from an
older release is upgraded in place on the first run.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from .models import Item, Story

# Each step upgrades from the previous version. Never edit a released step: add a new one.
MIGRATIONS: tuple[str, ...] = (
    # 1: the schema of cyber_watch.py 3.x (tables may already exist from before versioning)
    """
    CREATE TABLE IF NOT EXISTS seen (id TEXT PRIMARY KEY, ts INTEGER);
    CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS stories (
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, title TEXT, link TEXT, body TEXT,
      cves TEXT, tokens TEXT, sources TEXT, base INTEGER, uk INTEGER, pub INTEGER,
      kev INTEGER, status TEXT);
    CREATE TABLE IF NOT EXISTS social (
      id TEXT PRIMARY KEY, ts INTEGER, dep TEXT, src TEXT, link TEXT, text TEXT, uk INTEGER);
    CREATE TABLE IF NOT EXISTS runs (
      ts INTEGER, items INTEGER, news_ok INTEGER, news_total INTEGER,
      alerts INTEGER, digest INTEGER);
    """,
    # 2: incident follow-ups (resolved and escalating notices)
    """
    ALTER TABLE stories ADD COLUMN created INTEGER;
    ALTER TABLE stories ADD COLUMN alerted_at INTEGER;
    ALTER TABLE stories ADD COLUMN alert_sources INTEGER DEFAULT 0;
    ALTER TABLE stories ADD COLUMN escalated INTEGER DEFAULT 0;
    ALTER TABLE stories ADD COLUMN resolved_at INTEGER;
    UPDATE stories SET created = ts;
    UPDATE stories SET alerted_at = ts, alert_sources = json_array_length(sources)
      WHERE status = 'alerted';
    CREATE INDEX IF NOT EXISTS stories_ts ON stories (ts);
    CREATE INDEX IF NOT EXISTS stories_status ON stories (status);
    """,
)

# Columns added to cyber_watch.py 3.x without versioning: added in step 1 if missing
_LEGACY_COLUMNS = ("kind", "dep", "names")


class Store:
    """All database access. One instance per run; call commit() when the run succeeds."""

    def __init__(self, path: Path | str) -> None:
        self.con = sqlite3.connect(str(path))
        self.con.row_factory = sqlite3.Row
        self._migrate()

    # ---------- lifecycle ----------

    def _migrate(self) -> None:
        version: int = self.con.execute("PRAGMA user_version").fetchone()[0]
        for number, script in enumerate(MIGRATIONS, start=1):
            if version >= number:
                continue
            self.con.executescript(script)
            if number == 1:
                cols = {r["name"] for r in self.con.execute("PRAGMA table_info(stories)")}
                for col in _LEGACY_COLUMNS:
                    if col not in cols:
                        self.con.execute(f"ALTER TABLE stories ADD COLUMN {col} TEXT DEFAULT ''")
            self.con.execute(f"PRAGMA user_version = {number}")
        self.con.commit()

    def commit(self) -> None:
        self.con.commit()

    def close(self) -> None:
        self.con.close()

    @property
    def schema_version(self) -> int:
        return int(self.con.execute("PRAGMA user_version").fetchone()[0])

    # ---------- meta and seen ----------

    def meta(self, key: str, default: str | None = None) -> str | None:
        row = self.con.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return row["v"] if row else default

    def meta_float(self, key: str, default: float = 0.0) -> float:
        value = self.meta(key)
        return float(value) if value not in (None, "") else default

    def set_meta(self, key: str, value: object) -> None:
        self.con.execute(
            "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (key, str(value)),
        )

    def mark_seen(self, key: str, now: int) -> bool:
        """Record a key. True if it had not been seen before."""
        if self.con.execute("SELECT 1 FROM seen WHERE id=?", (key,)).fetchone():
            return False
        self.con.execute("INSERT INTO seen VALUES (?, ?)", (key, now))
        return True

    def is_empty(self) -> bool:
        count: int = self.con.execute("SELECT COUNT(*) FROM seen").fetchone()[0]
        return count == 0

    # ---------- stories ----------

    def story(self, story_id: int) -> Story:
        row = self.con.execute("SELECT * FROM stories WHERE id=?", (story_id,)).fetchone()
        if row is None:
            raise KeyError(story_id)
        return Story.from_row(row)

    def stories_since(self, ts: int) -> list[Story]:
        rows = self.con.execute("SELECT * FROM stories WHERE ts > ?", (ts,)).fetchall()
        return [Story.from_row(r) for r in rows]

    def stories_with_status(self, status: str, since: int | None = None) -> list[Story]:
        sql = "SELECT * FROM stories WHERE status=?"
        args: list[object] = [status]
        if since is not None:
            sql += " AND ts > ?"
            args.append(since)
        return [Story.from_row(r) for r in self.con.execute(sql, args).fetchall()]

    def recent_tokens(self, since: int) -> Iterable[str]:
        for (toks,) in self.con.execute("SELECT tokens FROM stories WHERE ts > ?", (since,)):
            yield toks or ""

    def add_story(
        self, item: Item, now: int, cves: Iterable[str], toks: Iterable[str], names: Iterable[str]
    ) -> int:
        cur = self.con.execute(
            "INSERT INTO stories (ts, created, title, link, body, cves, tokens, sources, base,"
            " uk, pub, kev, status, kind, dep, names)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'ignored',?,?,?)",
            (
                now,
                now,
                item.title,
                item.link,
                item.body,
                ",".join(sorted(cves)),
                " ".join(sorted(toks)),
                json.dumps([item.source]),
                item.score,
                int(item.uk),
                int(item.pub),
                int(item.kev),
                item.kind,
                item.dep,
                " ".join(sorted(names)),
            ),
        )
        assert cur.lastrowid is not None
        return cur.lastrowid

    def merge_into(self, story: Story, item: Item, now: int, cves: set[str]) -> None:
        sources = [*story.sources, *([item.source] if item.source not in story.sources else [])]
        self.con.execute(
            "UPDATE stories SET sources=?, base=?, uk=?, pub=?, kev=?, cves=?, body=?, ts=?"
            " WHERE id=?",
            (
                json.dumps(sources),
                max(story.base, item.score),
                int(story.uk or item.uk),
                int(story.pub or item.pub),
                int(story.kev or item.kev),
                ",".join(sorted(story.cves | cves)),
                story.body or item.body,
                now if item.kind == "resilience" else story.ts,
                story.id,
            ),
        )

    def set_status(self, story_ids: Iterable[int], status: str) -> None:
        self.con.executemany(
            "UPDATE stories SET status=? WHERE id=?", [(status, i) for i in story_ids]
        )

    def mark_alerted(self, story: Story, now: int) -> None:
        self.con.execute(
            "UPDATE stories SET status='alerted', alerted_at=?, alert_sources=? WHERE id=?",
            (now, len(story.sources), story.id),
        )

    def update(self, story_id: int, **values: Any) -> None:
        allowed = {"link", "escalated", "resolved_at", "status"}
        if not values or set(values) - allowed:
            raise ValueError(f"cannot update {sorted(set(values) - allowed)}")
        cols = ", ".join(f"{k}=?" for k in values)
        self.con.execute(f"UPDATE stories SET {cols} WHERE id=?", (*values.values(), story_id))

    # ---------- social ----------

    def add_social(
        self, *, post_id: str, ts: int, dep: str, src: str, link: str, text: str, uk: bool
    ) -> None:
        self.con.execute(
            "INSERT OR IGNORE INTO social VALUES (?,?,?,?,?,?,?)",
            (post_id, ts, dep, src, link, text, int(uk)),
        )

    def social_since(self, ts: int) -> list[sqlite3.Row]:
        return self.con.execute("SELECT * FROM social WHERE ts > ?", (ts,)).fetchall()

    # ---------- runs ----------

    def record_run(
        self, *, now: int, items: int, news_ok: int, news_total: int, alerts: int, digest: int
    ) -> None:
        self.con.execute(
            "INSERT INTO runs VALUES (?,?,?,?,?,?)",
            (now, items, news_ok, news_total, alerts, digest),
        )

    def recent_runs(self, limit: int) -> Sequence[sqlite3.Row]:
        return self.con.execute("SELECT * FROM runs ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()

    def run_totals(self, since: float) -> sqlite3.Row:
        row: sqlite3.Row = self.con.execute(
            "SELECT COUNT(*) n, COALESCE(SUM(items),0) i, COALESCE(SUM(alerts),0) a"
            " FROM runs WHERE ts > ?",
            (since,),
        ).fetchone()
        return row

    def prune(self, now: int) -> None:
        day = 86400
        self.con.execute("DELETE FROM seen WHERE ts < ? AND id NOT LIKE 'kev:%'", (now - 45 * day,))
        self.con.execute("DELETE FROM stories WHERE ts < ?", (now - 14 * day,))
        self.con.execute("DELETE FROM runs WHERE ts < ?", (now - 30 * day,))
        self.con.execute("DELETE FROM social WHERE ts < ?", (now - 2 * day,))
