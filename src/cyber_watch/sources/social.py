"""Early-warning sources: Hacker News, Bluesky, Mastodon and Reddit."""

from __future__ import annotations

import base64
import logging
import threading

import requests

from ..config import Secrets, SocialSources
from ..http import Http
from ..models import Entry, Post
from ..text import clean, iso_ts

log = logging.getLogger(__name__)

HN_SEARCH = "https://hn.algolia.com/api/v1/search_by_date"
BSKY_PUBLIC_SEARCH = "https://public.api.bsky.app/xrpc/app.bsky.feed.searchPosts"
BSKY_SEARCH = "https://bsky.social/xrpc/app.bsky.feed.searchPosts"
BSKY_LOGIN = "https://bsky.social/xrpc/com.atproto.server.createSession"
REDDIT_TOKEN = "https://www.reddit.com/api/v1/access_token"

HN_WINDOW_SECONDS = 3 * 3600


def fetch_hacker_news(http: Http, queries: tuple[str, ...], now: int) -> list[Entry] | None:
    """Hacker News stories from the last three hours, via the free Algolia search API."""
    found: dict[str, Entry] = {}
    ok = False
    for query in queries:
        try:
            response = http.get(
                HN_SEARCH,
                params={
                    "query": query,
                    "tags": "story",
                    "hitsPerPage": 30,
                    "numericFilters": f"created_at_i>{now - HN_WINDOW_SECONDS}",
                },
            )
            ok = True
            for hit in response.json().get("hits", []):
                key = "hn:" + hit["objectID"]
                link = hit.get("url") or f"https://news.ycombinator.com/item?id={hit['objectID']}"
                found[key] = {
                    "id": key,
                    "title": hit.get("title") or "",
                    "summary": "",
                    "link": link,
                    "ts": hit.get("created_at_i"),
                }
        except Exception as e:
            log.warning("Hacker News (%s): %s", query, e)
    return list(found.values()) if ok else None


class Bluesky:
    """Bluesky search. Uses the public API, and logs in only if that refuses."""

    def __init__(self, http: Http, secrets: Secrets) -> None:
        self.http = http
        self.handle = secrets.bluesky_handle
        self.password = secrets.bluesky_app_password
        self._token: str | None = None

    def _search(self, query: str) -> requests.Response:
        params = {"q": query, "sort": "latest", "limit": 50}
        try:
            return self.http.get(BSKY_PUBLIC_SEARCH, params=params)
        except requests.HTTPError:
            if not (self.handle and self.password):
                raise
            if self._token is None:
                login = self.http.post(
                    BSKY_LOGIN, json={"identifier": self.handle, "password": self.password}
                )
                self._token = str(login.json()["accessJwt"])
            return self.http.get(
                BSKY_SEARCH, params=params, headers={"Authorization": f"Bearer {self._token}"}
            )

    def fetch(self, queries: tuple[str, ...]) -> list[Post] | None:
        posts: list[Post] = []
        ok = False
        for query in queries:
            try:
                response = self._search(query)
                ok = True
                for p in response.json().get("posts", []):
                    rkey = p["uri"].rsplit("/", 1)[-1]
                    handle = p.get("author", {}).get("handle", "")
                    record = p.get("record", {})
                    posts.append(
                        Post(
                            id="bsky:" + p["uri"],
                            src="Bluesky",
                            link=f"https://bsky.app/profile/{handle}/post/{rkey}",
                            text=record.get("text", ""),
                            ts=iso_ts(record.get("createdAt") or p.get("indexedAt")),
                        )
                    )
            except Exception as e:
                log.warning("Bluesky (%s): %s", query, e)
        return posts if ok else None


def fetch_mastodon(http: Http, sources: SocialSources) -> list[Post] | None:
    posts: list[Post] = []
    ok = False
    for tag in sources.mastodon_tags:
        try:
            response = http.get(
                f"https://{tag.host}/api/v1/timelines/tag/{tag.tag}", params={"limit": 40}
            )
            ok = True
            for p in response.json():
                posts.append(
                    Post(
                        id=f"masto:{p.get('uri') or p['id']}",
                        src="Mastodon",
                        link=p.get("url") or p.get("uri", ""),
                        text=clean(p.get("content", "")),
                        ts=iso_ts(p.get("created_at")),
                    )
                )
        except Exception as e:
            log.warning("Mastodon (%s #%s): %s", tag.host, tag.tag, e)
    return posts if ok else None


class Reddit:
    """Reddit's API with an application-only login. Its RSS is blocked from cloud servers."""

    def __init__(self, http: Http, secrets: Secrets) -> None:
        self.http = http
        self.client_id = secrets.reddit_client_id
        self.client_secret = secrets.reddit_client_secret
        self._token: str | None = None
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.client_id and self.client_secret)

    def _login(self) -> str:
        with self._lock:
            if self._token is None:
                auth = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
                response = self.http.post(
                    REDDIT_TOKEN,
                    data={"grant_type": "client_credentials"},
                    headers={"Authorization": f"Basic {auth}"},
                )
                self._token = str(response.json()["access_token"])
            return self._token

    def fetch(self, subreddit: str) -> list[Entry] | None:
        try:
            token = self._login()
            response = self.http.get(
                f"https://oauth.reddit.com/r/{subreddit}/new?limit=50",
                headers={"Authorization": f"Bearer {token}"},
            )
            entries: list[Entry] = []
            for child in response.json()["data"]["children"]:
                d = child["data"]
                entries.append(
                    {
                        "id": "reddit:" + d["id"],
                        "title": d.get("title", ""),
                        "summary": d.get("selftext", "")[:600],
                        "ts": int(d.get("created_utc") or 0) or None,
                        "link": "https://www.reddit.com" + d.get("permalink", ""),
                    }
                )
            return entries
        except Exception as e:
            log.warning("r/%s (API): %s", subreddit, e)
            return None
