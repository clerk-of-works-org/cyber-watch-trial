"""Classification rules: the patterns and scores that decide what matters.

Everything here is pure: text in, numbers or labels out. Tuning alerting behaviour
should mostly mean editing this module or config/settings.toml.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlparse

from .models import Entry
from .text import CVE_RE

# ---------- sources ----------

# Crowd and self-check sources: fast but not official
UNCONFIRMED_SOURCES = frozenset({"Social reports", "Service checks", "Ransomware claims"})


def unconfirmed(source: str) -> bool:
    return source in UNCONFIRMED_SOURCES or source == "Hacker News" or source.startswith("r/")


# Public sector domains, for ransomware claims and breach data
PUBLIC_DOMAINS = (
    ".gov.uk", ".nhs.uk", ".nhs.net", ".sch.uk", ".ac.uk", ".police.uk",
    ".mod.uk", ".parliament.uk", ".gov.scot", ".gov.wales", ".llyw.cymru",
)  # fmt: skip

# Publishers on .uk domains count as UK, as do these UK outlets on other domains
UK_PUBLISHERS = frozenset(
    {
        "bbc.com", "theguardian.com", "ft.com", "thetimes.com", "news.sky.com", "itv.com",
        "gbnews.com", "scotsman.com", "heraldscotland.com", "thenational.scot",
        "nationalworld.com", "computerweekly.com", "theregister.com", "ukauthority.com",
        "publictechnology.net", "digitalhealth.net", "nursingtimes.net", "lgcplus.com",
        "tes.com", "policeprofessional.com", "policeoracle.com", "infosecurity-magazine.com",
        "itpro.com", "standard.co.uk", "nottinghampost.com", "devonlive.com",
        "cornwalllive.com", "kentlive.news", "essexlive.news", "surreylive.news",
        "sussexlive.news", "hertfordshiremercury.co.uk", "independent.co.uk",
    }
)  # fmt: skip


def uk_publisher(entry: Entry) -> bool | None:
    """Whether a news search result came from a UK outlet, or None if it doesn't say."""
    src = entry.get("source") or {}
    href = (src.get("href") if isinstance(src, dict) else getattr(src, "href", "")) or ""
    host = urlparse(str(href)).netloc.lower().removeprefix("www.")
    if not host:
        return None
    return host.endswith(".uk") or host in UK_PUBLISHERS


# ---------- cyber scoring ----------

KEYWORDS: tuple[tuple[re.Pattern[str], int], ...] = tuple(
    (re.compile(pattern), weight)
    for pattern, weight in (
        (r"zero[- ]day|0-day", 4),
        (r"actively exploited|exploited in the wild|under active attack", 4),
        (r"emergency (patch|update|directive)|out-of-band", 3),
        (r"\brce\b|remote code execution", 3),
        (r"critical( [\w.-]+){0,2} (vulnerabilit(y|ies)|flaws?|bugs?|zero-day)", 3),
        (r"ransomware", 3),
        (r"data breach|breached|data leak", 2),
        (r"supply[- ]chain (attack|compromise)", 3),
        (r"cyber ?attack|cyber incident", 2),
        (r"auth(entication)? bypass|bypass(es)? auth(entication)?|privilege escalation", 2),
        (r"\bncsc\b|\bcisa\b", 1),
    )
)

# UK public sector, unambiguous terms: biggest boost and top alert priority
UK_PUBLIC_STRONG = re.compile(
    r"\bnhs\b|\bgov\.uk\b|cabinet office|\bhmrc\b|\bdwp\b|\bdsit\b|home office|"
    r"ministry of defence|\bhmcts\b|\bdvla\b|information commissioner|national archives|"
    r"local authorit|\bncsc\b|one login|\bnational crime agency",
    re.I,
)
# Ambiguous public sector terms: only count when there is also a UK link
UK_PUBLIC_WEAK = re.compile(
    r"\bcouncil\b|\bpolice\b|\bschools?\b|\buniversit|\bhospital|\bacademy trust|"
    r"housing association|\bgp practice|fire and rescue|\bico\b|\bnao\b|\bnca\b|\bmod\b",
    re.I,
)
# Wider UK links: smaller boost
UK_GENERAL = re.compile(
    r"\buk\b|\bu\.k\.|britain|british|england|scotland|wales|northern ireland|london|"
    r"manchester|newcastle|north east|birmingham|leeds|liverpool|sheffield|bristol|nottingham|"
    r"leicester|glasgow|edinburgh|cardiff|belfast|southampton|portsmouth|brighton|plymouth|"
    r"\bhull\b|bradford|coventry|\bderby\b|wolverhampton|sunderland|aberdeen|dundee|swansea|"
    r"oxford|cambridge|norwich|exeter|\bkent\b|essex|surrey|sussex|yorkshire|lancashire|devon|"
    r"cornwall|midlands|cumbria|teesside|merseyside|\bwelsh\b|\bscottish\b|\bnhs\b|\bbbc\b|"
    r"\bbt\b|\bvodafone\b|\bbarclays\b|\blloyds\b|"
    r"\bnatwest\b|\bnational grid\b|\bnetwork rail\b|\bnorthumb",
    re.I,
)
# Another country named: ambiguous words like "police" or "council" are not UK public sector
FOREIGN = re.compile(
    r"\b(german|germany|french|france|american|united states|u\.s\.|\bus\b|australian?|australia|"
    r"canad(a|ian)|india|indian|dutch|netherlands|spanish|spain|italian|italy|japan(ese)?|"
    r"chin(a|ese)|russian?|russia|ukrain(e|ian)|israel(i)?|singapore|new zealand|brazil(ian)?|"
    r"mexic(o|an)|belgi(um|an)|swiss|switzerland|swed(en|ish)|norw(ay|egian)|den(mark|ish)|"
    r"finland|finnish|pol(and|ish)|austria(n)?|portug(al|uese)|greek|greece|turk(ey|ish)|"
    r"korean?|korea|taiwan(ese)?|vietnam(ese)?|philippines|filipino|indonesia(n)?|"
    r"malaysia(n)?|south africa(n)?|nigeria(n)?|kenya(n)?|egypt(ian)?|saudi|emirates|uae|"
    r"iran(ian)?|pakistan(i)?|argentin(a|e|ian)|chile(an)?|colombia(n)?|texas|california|"
    r"new york|florida|ohio)\b",
    re.I,
)
# Arrests, takedowns and court cases are news about attackers, not incidents to act on
ENFORCEMENT = re.compile(
    r"\b(seize[sd]?|seizure|dismantle[sd]?|takedown|taken down|take down|arrest(s|ed)?|"
    r"charged|sentenced|jailed|convicted|extradited|indicted|pleads? guilty|sanction(s|ed)|"
    r"disrupt(s|ed)? [\w\s-]{0,30}(gang|group|network|operation)|deals? (a )?blow|"
    r"police (target|targets|targeted|swoop)|crackdown)\b",
    re.I,
)
# A news search result must actually be about an incident: Google matches words anywhere
# in an article, so the headline has to say so
INCIDENT_TITLE = re.compile(
    r"cyber|hack(ed|er|ers|ing)?\b|ransomware|malware|breach|data leak|leaked|outage|"
    r"\bit (failure|fault|issues?|problems?|glitch|systems?|meltdown)\b|"
    r"systems? (down|failure|outage)|"
    r"critical incident|major incident|phishing|ddos|denial of service|offline|"
    r"(down|disruption) for|not working|unable to (access|log ?in|sign ?in)|"
    r"crash(es|ed|ing)?\b|blue screen|\bbsod\b|(is|are|goes|went) down\b|takes? down|"
    r"knocks? .{0,40}offline|"
    # Critical national infrastructure failures
    r"power cuts?\b|\b(failure|fault|glitch)\b",
    re.I,
)
# Stories about an outage that is over, or about its aftermath
RETRO = re.compile(
    r"after (the |a |last |this |its |sunday's |monday's |weekend's )?([\w'-]+ ){0,3}"
    r"(outage|crash|meltdown|incident)|"
    r"lessons|post-?mortem|root cause|\b\d+[- ]hours?\b|\bwoes\b|requires|explained|anniversary|"
    r"(a )?year (on|after)|report finds|cost of|compensation|refunds?|blamed|caused by",
    re.I,
)
# Signs an outage is happening now
LIVE = re.compile(
    r"\b(is|are) (still )?down\b|down for|outage (hits|hitting|affects|affecting|disrupts|leaves)|"
    r"takes? down|taking down|knock(s|ing)? .{0,40}offline|goes down|"
    r"disrupt(s|ing)\b|users report|reports of|ongoing|currently|right now|not working|"
    r"can'?t access|unable to|struggling|live updates|\blive\b|investigating",
    re.I,
)


def score(text: str, watchlist: Iterable[str] = ()) -> tuple[int, bool, bool]:
    """Score a story for cyber relevance. Returns (score, uk_linked, uk_public_sector)."""
    lowered = text.lower()
    total = sum(weight for pattern, weight in KEYWORDS if pattern.search(lowered))
    if CVE_RE.search(text):
        total += 2
    total += 2 * sum(1 for w in watchlist if w in lowered)
    general = bool(UK_GENERAL.search(text))
    foreign = bool(FOREIGN.search(text))
    pub = bool(UK_PUBLIC_STRONG.search(text)) or (
        general and not foreign and bool(UK_PUBLIC_WEAK.search(text))
    )
    uk = pub or general
    if pub:
        total += 4
    elif uk:
        total += 2
    if ENFORCEMENT.search(text):
        total -= 2
    return total, uk, pub


def is_public_body(text: str, domain: str = "") -> bool:
    domain = (domain or "").lower().strip("/")
    if any(domain.endswith(d) or (d + "/") in domain for d in PUBLIC_DOMAINS):
        return True
    return bool(
        UK_PUBLIC_STRONG.search(text)
        or re.search(
            r"\b(council|nhs|school|academy|university|college|police|constabulary|"
            r"fire and rescue|borough|hospital)\b",
            text,
            re.I,
        )
    )


# ---------- resilience ----------

RES_MAJOR = re.compile(
    r"major outage|global outage|worldwide|widespread|multiple services|multiple regions|"
    r"multiple products|all regions|nationwide|across the uk|critical incident|major incident|"
    r"business continuity incident",
    re.I,
)
RES_OUTAGE = re.compile(
    r"\boutage|\bdisruption|unavailable|unable to|cannot|can't|not working|\bdown\b|offline|"
    r"experiencing issues|service issues|knocked offline|taken offline|"
    r"sign[- ]?in (issues|problems)|technical (difficult|issue|problem)|"
    r"power cuts?\b|blackout|(system|signall?ing|it) (failure|fault)|glitch",
    re.I,
)
RES_DEGRADE = re.compile(
    r"degraded|degradation|investigating|increased error|elevated error|error rates|impaired|"
    r"connectivity|latency|delays|slowness|intermittent",
    re.I,
)
RES_DONE = re.compile(
    r"\bresolved\b|\bcompleted\b|operating normally|\brestored\b|post[- ]?incident|"
    r"\bpir\b|\bmitigated\b",
    re.I,
)
# Phrases that mean an incident is over, wherever they appear in a status update
RES_OVER = re.compile(
    r"has been (resolved|mitigated|fixed)|is (now )?(resolved|mitigated)|was resolved|"
    r"(was|were) mitigated|summary of impact|post[- ]?incident (review|report)|"
    r"we will publish a (preliminary|final)|incident (has )?ended|ended at \d",
    re.I,
)
# The latest update on a status page, usually first in the body, saying it is over
RES_OVER_LEAD = re.compile(r"\b(resolved|completed|postmortem|post[- ]?incident)\b", re.I)
RES_PLANNED = re.compile(r"maintenance|scheduled|planned", re.I)
RES_UK = re.compile(
    r"eu-west-2|europe-west2|uk south|uk west|\buk\b|united kingdom|\blondon\b|\bbritish\b|"
    r"\bnhs\b|gov\.uk|eu-west-1|west europe|north europe|europe-west1|\bireland\b|\bdublin\b",
    re.I,
)

# Providers so widely shared that a big incident anywhere can take UK services down with it
CORE_DEPS = frozenset(
    {"aws", "azure", "m365", "gcp", "cloudflare", "akamai", "fastly", "crowdstrike", "okta",
     "zscaler"}
)  # fmt: skip
GLOBAL_SCOPE = re.compile(
    r"\bglobal(ly)?\b|worldwide|widespread|"
    r"multiple (regions|services|products|locations|data ?cent(er|re)s)|"
    r"all (regions|customers|users)|multi-region|across (the )?(world|globe|regions)",
    re.I,
)
CORE_SERVICES: dict[str, re.Pattern[str]] = {
    dep: re.compile(pattern, re.I)
    for dep, pattern in {
        # us-east-1 hosts control planes that other regions depend on
        "aws": r"(us-east-1|n\.? virginia).*(dynamodb|ec2|\biam\b|\bsts\b|\bs3\b|lambda|route ?53|"
        r"cloudfront|sqs|api gateway|load balanc|multiple|many services)|route ?53|cloudfront|"
        r"\biam\b|identity and access",
        "azure": r"front door|entra|azure ad|active directory|authentication|sign[- ]?in|"
        r"resource manager|\barm\b|azure portal",
        "m365": r"exchange online|outlook|teams|sharepoint|onedrive|sign[- ]?in|authentication|"
        r"admin cent(er|re)|microsoft 365|office 365",
        "gcp": r"\biam\b|identity|authentication|cloud dns|load balanc|workspace|gmail|"
        r"google cloud console",
        "cloudflare": r"1\.1\.1\.1|core proxy|cdn and security|global network|zero trust|access|"
        r"elevated (5\d\d|errors) (across|globally)",
        "akamai": r"edge|delivery network|dns|\bcdn\b",
        "fastly": r"edge|delivery|\bcdn\b|compute",
        "crowdstrike": r"falcon|sensor|content update|blue screen|bsod|crash",
        "okta": r"sign[- ]?in|login|authentication|\bsso\b|unable to access",
        "zscaler": r"internet access|private access|\bzia\b|\bzpa\b",
    }.items()
}
# In news and posts: an outage big enough to be felt widely
BIG_IMPACT = re.compile(
    r"takes? down|taking down|knock(s|ed|ing)? .{0,40}(offline|out)|thousands|millions|"
    r"websites|\bapps\b|major|massive|huge|widespread|worldwide|global",
    re.I,
)
PIR = re.compile(r"post[- ]?incident (review|report)|\bpir\b|root cause analysis|\brca\b", re.I)


def core_critical(dep: str, text: str, *, news: bool = False) -> bool:
    """A big enough incident at a core provider to matter in the UK, wherever it happened."""
    if dep not in CORE_DEPS:
        return False
    services = CORE_SERVICES.get(dep)
    return bool(
        GLOBAL_SCOPE.search(text)
        or (services and services.search(text))
        or (news and BIG_IMPACT.search(text))
    )


# Key dependencies the UK public sector leans on
DEPS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.I), key)
    for pattern, key in (
        (r"\baws\b|amazon web services|\bec2\b|route ?53|dynamodb", "aws"),
        (r"\bazure\b|front door", "azure"),
        (
            r"microsoft 365|office 365|\bm365\b|outlook\.com|microsoft outlook|"
            r"\boutlook (is |was )?(down|outage|email)|microsoft teams|"
            r"\bteams (is |was )?(down|outage)|"
            r"exchange online|\bentra\b|onedrive|sharepoint|microsoft outage",
            "m365",
        ),
        (r"google cloud|\bgcp\b|google workspace|\bgmail\b", "gcp"),
        (r"cloudflare", "cloudflare"),
        (r"crowdstrike", "crowdstrike"),
        (r"\bokta\b", "okta"),
        (r"\bgithub\b", "github"),
        (r"akamai", "akamai"),
        (r"fastly", "fastly"),
        (r"zscaler", "zscaler"),
        (r"\bzoom\b", "zoom"),
        (r"\bslack\b", "slack"),
        (r"atlassian|jira|confluence", "atlassian"),
        (r"servicenow", "servicenow"),
        (r"salesforce", "salesforce"),
        (r"oracle cloud", "oracle"),
        (r"one login", "onelogin"),
        (r"gov\.uk notify", "notify"),
        (r"gov\.uk pay", "govukpay"),
        (r"\bjisc\b|janet network", "jisc"),
        (r"\bcapita\b", "capita"),
        (r"fujitsu", "fujitsu"),
        (r"openreach|\bbt\b|vodafone|virgin media|\bee\b", "telecoms"),
    )
)

# Critical national infrastructure. Only used for news searches: social posts about power cuts
# anywhere in the world must not cluster into UK early warnings.
CNI_DEPS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.I), key)
    for pattern, key in (
        (r"\b999\b|\b111\b|emergency (call|services|number)", "emergency"),
        (r"air traffic control|\bnats\b", "nats"),
        (r"power cuts?|national grid|blackout", "power"),
        (r"signall?ing|network rail", "rail"),
        (r"card payments?|payment systems?|faster payments|\bchaps\b|\bbacs\b|cash machines?",
         "payments"),
    )
)  # fmt: skip

DEP_NAMES: dict[str, str] = {
    "aws": "AWS", "azure": "Azure", "m365": "Microsoft 365", "gcp": "Google Cloud",
    "cloudflare": "Cloudflare", "crowdstrike": "CrowdStrike", "okta": "Okta", "github": "GitHub",
    "akamai": "Akamai", "fastly": "Fastly", "zscaler": "Zscaler", "zoom": "Zoom", "slack": "Slack",
    "atlassian": "Atlassian", "servicenow": "ServiceNow", "salesforce": "Salesforce",
    "oracle": "Oracle Cloud", "onelogin": "GOV.UK One Login", "notify": "GOV.UK Notify",
    "govukpay": "GOV.UK Pay", "govuk": "GOV.UK", "nhs": "NHS", "capita": "Capita",
    "fujitsu": "Fujitsu", "telecoms": "UK telecoms", "hmrc": "HMRC", "dwp": "DWP",
    "dvla": "DVLA", "dns": "Public DNS", "jisc": "Jisc (Janet)", "webex": "Webex",
    "emergency": "Emergency services", "nats": "Air traffic control", "power": "Power network",
    "rail": "Rail network", "payments": "Payment systems",
}  # fmt: skip


def dep_name(dep: str) -> str:
    return DEP_NAMES.get(dep, dep)


def dep_of(text: str, *, infrastructure: bool = False) -> str:
    """The provider or service a story is about, or "" if none is recognised."""
    patterns = DEPS + CNI_DEPS if infrastructure else DEPS
    return next((key for pattern, key in patterns if pattern.search(text)), "")


def resilience_score(
    title: str, body: str, *, status_source: bool, uk_source: bool, dep: str = ""
) -> int:
    """Score a story as an outage. 0 means it is not an outage worth tracking."""
    text = f"{title} {body}"
    dep = dep or dep_of(text)
    if not (
        status_source
        or dep
        or UK_PUBLIC_STRONG.search(text)
        or (uk_source and UK_PUBLIC_WEAK.search(text))
    ):
        return 0
    major = bool(RES_MAJOR.search(text))
    # A big incident at a core provider counts as UK-affecting wherever it is
    uk = uk_source or bool(RES_UK.search(text)) or core_critical(dep, text, news=not status_source)
    total = 0
    if major:
        total += 4
    if RES_OUTAGE.search(text):
        total += 2
    if RES_DEGRADE.search(text):
        total += 1
    if RES_DONE.search(title) or RES_PLANNED.search(title):
        total -= 4  # resolved notices and planned maintenance are not incidents
    if status_source and status_says_over(body):
        return 0
    if total <= 0:
        return 0
    total += 2  # a dependency, or a public sector body
    if uk:
        total += 3
    if status_source and major:
        total += 2
    if status_source and not (major or uk):
        total = min(total, 3)  # minor non-UK blip on a status page
    return total


def status_says_over(body: str) -> bool:
    """The latest update (first on most status pages) says the incident is over."""
    return bool(RES_OVER_LEAD.search(body[:70]) or RES_OVER.search(body))


def is_resolution(title: str, body: str) -> bool:
    """A status page entry announcing an incident is over (not planned maintenance)."""
    if RES_PLANNED.search(title) or PIR.search(title):
        return False
    return bool(RES_DONE.search(title) or status_says_over(body))


# ---------- social posts ----------

# Stricter than the status page patterns: social posts are noisy
RES_SOCIAL = re.compile(
    r"\b(is|are|goes|going|seems|still|just went) (completely |totally )?down\b|"
    r"\bis \w+( \w+)? down\b|"
    r"down for (anyone|everyone|me|us)|not working|can'?t (log|sign) ?in|unable to (log|sign) ?in|"
    r"anyone else (having|seeing|getting)|having (issues|problems|trouble)|"
    r"outage (right now|again|today|here|this morning|this afternoon)|\b5\d\d errors?\b|"
    r"throwing errors",
    re.I,
)
# Shared articles, analysis and talk about past outages are not people reporting a problem now
NEWS_SHARE = re.compile(
    r"https?://|www\.|\U0001f4f0|\*\*|\bsource:|\bvia @|read more|\b\d+[- ]hours?\b|post-?mortem|"
    r"root cause|\bwoes\b|according to|\breports? (that|say)|explained|analysis|yesterday|"
    r"last (week|month|night)|earlier this (week|month|year)",
    re.I,
)
_SHORT_OUTAGE = re.compile(r"\boutage\b", re.I)
_SHORT_POST = 80


def first_hand_dep(text: str) -> str:
    """The provider a post reports a problem with right now, or "" if it isn't such a report."""
    dep = dep_of(text)
    # A short post just saying "X outage" usually is someone reporting it; a long one is news
    first_hand = RES_SOCIAL.search(text) or (len(text) < _SHORT_POST and _SHORT_OUTAGE.search(text))
    if not dep or not first_hand or RES_DONE.search(text) or NEWS_SHARE.search(text):
        return ""
    return dep


# ---------- digest ----------

# Background pieces rather than something happening now
NEWSY = re.compile(
    r"what (has|we know|happened)|explained|explainer|investigation|inquiry|reports? (finds|says)|"
    r"cost of|lessons|analysis|opinion|how to|\bwarns?\b|warning|calls? for|\bplans?\b|funding|"
    r"survey|review|anniversary|a year after|months after|interview|podcast",
    re.I,
)
