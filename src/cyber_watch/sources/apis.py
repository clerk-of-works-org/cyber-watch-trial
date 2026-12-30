"""JSON APIs: CISA KEV, EPSS, ransomware.live, Have I Been Pwned and Cloudflare Radar."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

from ..http import Http
from ..models import Item
from ..rules import PUBLIC_DOMAINS, UK_GENERAL, is_public_body
from ..text import clean, iso_ts

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
RANSOM_URL = "https://api.ransomware.live/v2/countryvictims/GB"
HIBP_URL = "https://haveibeenpwned.com/api/v3/breaches"
RADAR_URL = "https://api.cloudflare.com/client/v4/radar/annotations/outages"

Keyed = list[tuple[str, Item]]


def fetch_kev(http: Http) -> list[dict[str, Any]] | None:
    try:
        vulns: list[dict[str, Any]] = (
            http.get(KEV_URL, timeout=30).json().get("vulnerabilities", [])
        )
        return vulns
    except Exception as e:
        log.warning("CISA KEV: %s", e)
        return None


def epss_lookup(http: Http, cves: Sequence[str]) -> dict[str, float]:
    """EPSS exploit likelihood (0 to 1) for each CVE FIRST has a score for."""
    if not cves:
        return {}
    try:
        data = http.get(EPSS_URL, params={"cve": ",".join(cves)}).json().get("data", [])
    except Exception as e:
        log.warning("EPSS: %s", e)
        return {}
    return {d["cve"].upper(): float(d["epss"]) for d in data}


def fetch_ransomware_claims(http: Http, now: int, max_age_hours: int) -> Keyed | None:
    """Leak-site claims against UK organisations, kept only when the victim is a public body."""
    try:
        data = http.get(RANSOM_URL, timeout=20).json()
    except Exception as e:
        log.warning("Ransomware claims: %s", e)
        return None
    rows = data if isinstance(data, list) else data.get("victims") or data.get("data") or []
    out: Keyed = []
    for v in rows:
        name = v.get("victim") or v.get("post_title") or ""
        domain = v.get("domain") or v.get("website") or ""
        stamp = v.get("discovered") or v.get("published") or v.get("attackdate") or ""
        when = iso_ts(stamp.replace(" ", "T")) or 0
        if not name or now - when > max_age_hours * 3600:
            continue
        desc = clean(v.get("description") or "")[:200]
        if not is_public_body(f"{name} {domain} {desc}", domain):
            continue
        group = v.get("group") or v.get("group_name") or "unknown group"
        link = (
            v.get("url")
            or v.get("post_url")
            or f"https://www.ransomware.live/search?q={quote(name)}"
        )
        out.append(
            (
                f"rw:{group}:{name}",
                Item(
                    source="Ransomware claims",
                    title=f"Ransomware claim: {name} ({group})",
                    link=link,
                    body=f"Unconfirmed claim on a ransomware leak site. {desc}".strip(),
                    score=9,
                    uk=True,
                    pub=True,
                ),
            )
        )
    return out


def fetch_breaches(http: Http, now: int, max_age_hours: int) -> Keyed | None:
    """Breaches newly added to Have I Been Pwned that involve UK organisations."""
    try:
        data = http.get(HIBP_URL, timeout=20).json()
    except Exception as e:
        log.warning("Have I Been Pwned: %s", e)
        return None
    out: Keyed = []
    for b in data:
        added = iso_ts(b.get("AddedDate")) or 0
        if now - added > max_age_hours * 3600 or b.get("IsSpamList") or b.get("IsFabricated"):
            continue
        domain = (b.get("Domain") or "").lower()
        title = b.get("Title", "")
        desc = clean(b.get("Description") or "")
        pub = is_public_body(f"{title} {desc}", domain) and (
            domain.endswith(".uk")
            or bool(UK_GENERAL.search(desc))
            or any(domain.endswith(d) for d in PUBLIC_DOMAINS)
        )
        uk = pub or domain.endswith(".uk") or bool(UK_GENERAL.search(f"{title} {desc}"))
        if not uk:
            continue
        count = b.get("PwnCount") or 0
        name = b.get("Name", "")
        out.append(
            (
                "hibp:" + name,
                Item(
                    source="Have I Been Pwned",
                    title=f"Breach added to Have I Been Pwned: {title} ({count:,} accounts)",
                    link=f"https://haveibeenpwned.com/PwnedWebsites#{name}",
                    body=desc[:300],
                    score=8 if pub else 5,
                    uk=True,
                    pub=pub,
                ),
            )
        )
    return out


def fetch_radar_outages(http: Http, token: str | None) -> Keyed | None:
    """UK internet outages detected by Cloudflare Radar (needs a free API token)."""
    if not token:
        return []
    try:
        data = http.get(
            RADAR_URL,
            params={"location": "GB", "dateRange": "1d", "limit": 20},
            headers={"Authorization": f"Bearer {token}"},
        ).json()
    except Exception as e:
        log.warning("Cloudflare Radar: %s", e)
        return None
    out: Keyed = []
    for a in (data.get("result") or {}).get("annotations", []):
        outage = a.get("outage") or {}
        cause = (outage.get("outageCause") or "unknown cause").replace("_", " ").lower()
        desc = a.get("description") or ""
        ended = " (ended)" if a.get("endDate") else ""
        asns = ", ".join(map(str, a.get("asns") or [])) or "not given"
        parts = (desc.rstrip(".") + "." if desc else "", f"Networks affected (ASN): {asns}.")
        out.append(
            (
                "radar:" + str(a.get("id")),
                Item(
                    source="Cloudflare Radar",
                    title=f"UK internet outage detected: {cause}{ended}",
                    link=a.get("linkedUrl") or "https://radar.cloudflare.com/outage-center",
                    body=" ".join(p for p in parts if p),
                    score=4 if ended else 8,
                    uk=True,
                    kind="resilience",
                    dep="telecoms",
                ),
            )
        )
    return out
