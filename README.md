# cyber-watch-trial

> This is a copy for a trial. It has no alert workflow and sends no alerts, so the parts below on secrets, scheduling and monitoring do not apply to it.

[![ci](https://github.com/clerk-of-works-org/cyber-watch-trial/actions/workflows/ci.yml/badge.svg)](https://github.com/clerk-of-works-org/cyber-watch-trial/actions/workflows/ci.yml)

Phone alerts for UK public sector cyber incidents, outages and serious vulnerabilities.

Every 30 minutes, cyber watch checks about 70 sources in parallel, merges duplicate reports of the same story, scores each one for UK public sector relevance and severity, and sends alerts to your phone through [ntfy](https://ntfy.sh). It runs on GitHub Actions, a run takes under 20 seconds, and it costs nothing.

## What you get

| Message | When | Example |
| --- | --- | --- |
| Urgent alert | As it happens | `🚨🏛️ [High] CC-4918 - Active Exploitation of IIS Vulnerability` |
| More urgent items | When a run finds more than 5 urgent items | `3 more urgent items`, listing them in one message |
| Early warning | As it happens | `Early warning: Azure: 4 people reporting problems in the last hour` |
| Confirmed | When an official source matches an early warning | `Confirmed: Azure: Multiple services impacted in multiple regions` |
| Escalating | When an alerted story spreads to 4 or more sources | `Escalating: Leeds City Council hit by cyber attack` |
| Resolved | When a provider says an outage you were alerted to is over | `Resolved: Azure: Virtual Machines - UK South`, lasted about 1h 30m |
| Recovered | When a failing service check passes again | `Recovered: HMRC online services back to normal` |
| Morning digest | First run after 07:00 every day, even after a quiet night | `Morning digest: 9 items, 2 UK public sector incidents` |
| Needs attention | Most feeds failing, or nothing new for 12 hours | `Cyber watch needs attention` |

The emoji on each alert shows what it is: 🏛️ UK public sector, ☁️ outage, 🐛 vulnerability, ⚠️ early warning, 💀 ransomware claim, 📈 escalating, ✅ resolved. Long headlines are shortened at a whole word, with the full headline in the message.

The morning digest lists up to 15 items in sections: UK public sector incidents, UK public sector other news (explainers, investigations, arrests), outages, vulnerabilities and other. Anything beyond 15 is counted, then dropped, so the digest never builds a backlog. It ends with a health line: runs since the last digest, items checked, urgent alerts and any failing sources. On Mondays it adds a weekly summary. **If the digest doesn't arrive, something is broken.** Set up the [dead man's switch](#dead-mans-switch) so you are told when that happens.

### What counts as urgent

- **UK public sector incidents:** NHS England High alerts, GOV.UK platform and HMRC service incidents, ransomware claims against public bodies, public sector breaches.
- **Serious outages:** major or worldwide incidents, anything in a UK or nearby region (AWS eu-west-2 and eu-west-1, Azure UK South, West and North Europe), and UK public sector IT failures in the news.
- **Core provider incidents anywhere:** AWS, Azure, Microsoft 365, Google Cloud, Cloudflare, Akamai, Fastly, CrowdStrike, Okta and Zscaler are shared by so much of the UK public sector that a big incident anywhere counts. That means global or multi-region incidents, AWS us-east-1 (which hosts control planes other regions depend on), shared services such as Azure Front Door, Entra ID, IAM, DNS and CDN networks, and news of a live outage taking down well-known services. Minor regional incidents elsewhere stay quiet.
- **Critical national infrastructure:** widespread failures of 999 and NHS 111, air traffic control, the power network, rail signalling and payment systems. Local faults go to the digest.
- **Exploited vulnerabilities:** zero-days, active exploitation, CISA KEV entries on the watchlist, and CVEs with a high exploit likelihood (EPSS).
- **Early warnings:** several people reporting the same provider within an hour, or a service check failing twice in a row.
- **Not urgent:** arrests, takedowns and court cases go to the digest, even when they involve UK police.

Everything else that passes the relevance threshold goes in the morning digest, including core providers' post-incident reviews and news looking back at their outages.

## Sources

All sources are listed in [`config/sources.toml`](config/sources.toml).

**UK public sector**
- NCSC, NHS England cyber alerts, GOV.UK cyber news
- GOV.UK One Login, Notify and Pay status pages
- HMRC service availability: issues and fixes HMRC posts on GOV.UK
- Ransomware leak-site claims against UK public bodies (ransomware.live, filtered to .gov.uk, .nhs.uk, .sch.uk, .ac.uk, .police.uk, councils and similar)
- New UK breaches on Have I Been Pwned
- Google News searches for cyber attacks, IT outages, ransomware and data breaches at councils, the NHS, schools, universities and police; failures of critical services; and outages at the core providers. A result only counts if its headline is about an incident, and only counts as UK if a UK outlet published it or it names a UK place.

**Cyber**
- CISA advisories and the Known Exploited Vulnerabilities catalogue
- CERT-EU advisories
- Vendor advisories: Cisco, Fortinet, Palo Alto, Ivanti, SonicWall
- BleepingComputer, The Hacker News, Krebs, The Register, SecurityWeek, The Record, Computer Weekly, Infosecurity Magazine, BBC Technology, UKAuthority
- EPSS exploit likelihood scores from FIRST

**Outages**
- Status pages: AWS, Azure, Microsoft 365, Google Cloud, Google Workspace, Cloudflare, Akamai, Fastly, Okta, Zscaler, GitHub, Jira, Confluence, Slack, Zoom, Webex
- Cloudflare Radar UK internet outages

**Early warning**
- Bluesky, Mastodon and Hacker News posts, grouped by provider
- Reddit, if API credentials are set
- 19 service checks: Microsoft sign-in, Outlook, Teams, Azure, AWS London, Cloudflare, Google sign-in, Okta, GOV.UK, One Login, Notify, GOV.UK Pay, NHS website, NHS login, HMRC, Universal Credit, DVLA, Cloudflare DNS, Google DNS

## How it works

1. **Fetch.** All sources are fetched at once, so a run stays under a minute.
2. **Filter.** Items older than 48 hours, resolved incidents, planned maintenance and minor non-UK blips are dropped. A source seen for the first time is recorded silently, so adding a feed never floods you.
3. **Merge.** Items are grouped into stories by shared CVE, by provider during an outage, by similar headlines, or by a shared name (such as a ransomware gang) on the same day. Stories about different CVEs are never merged. A merged story shows every source, and wider coverage raises its score.
4. **Score.** Keywords, CVEs, the watchlist, UK and public sector links, NHS severity and EPSS combine into one score.
5. **Send.** Urgent stories alert straight away: up to 5 separately, then any more in one combined alert. The rest wait for the morning digest. Failed sends are retried on the next run.
6. **Follow up.** Status page updates are tracked, so you hear when an outage you were alerted to is resolved, and when an alerted story spreads widely.

State is kept in `seen.db`, stored in GitHub's Actions cache between runs, not in the repo. Its schema is versioned, so upgrades migrate it in place.

## Setup

### Secrets

Add secrets under **Settings > Secrets and variables > Actions**.

| Secret | Required | What it is |
| --- | --- | --- |
| `NTFY_TOPIC` | Yes | A long, random ntfy topic name. Subscribe to the same topic in the ntfy phone app. Anyone who knows it can read your alerts. |
| `HEALTHCHECK_URL` | Recommended | Ping URL for the [dead man's switch](#dead-mans-switch). |
| `BLUESKY_HANDLE`, `BLUESKY_APP_PASSWORD` | No | Bluesky search, if the public API refuses. Use an app password, not your main password. |
| `CLOUDFLARE_API_TOKEN` | No | Cloudflare Radar UK internet outages. Account token with Radar Read only. |
| `REDDIT_CLIENT_ID`, `REDDIT_CLIENT_SECRET` | No | Reddit, via a "script" app at reddit.com/prefs/apps. Reddit is skipped without these. |
| `ANTHROPIC_API_KEY` | No | A one-line Claude summary on urgent alerts. Small cost per alert. |

### Scheduling

GitHub's own scheduler is best effort and often skips runs on small repositories, so an external timer starts the workflow. A free [cron-job.org](https://cron-job.org) job every 30 minutes calls:

```
POST https://api.github.com/repos/<owner>/<repo>/actions/workflows/cyber-watch.yml/dispatches
Authorization: Bearer <fine-grained token, this repo only, Actions read and write>
Accept: application/vnd.github+json
X-GitHub-Api-Version: 2022-11-28
Content-Type: application/json
Body: {"ref":"main"}
```

The workflow's `schedule:` block stays as a backup. Runs never overlap.

### Dead man's switch

The morning digest tells you things are working, but nothing in this repo can tell you it has stopped. A free [healthchecks.io](https://healthchecks.io) check can:

1. Create a check with a period of 30 minutes and a grace time of 90 minutes.
2. Under **Integrations**, add ntfy with the same topic, so a missed check reaches your phone like any other alert.
3. Copy the check's ping URL into the `HEALTHCHECK_URL` secret.

Every successful run pings the URL, and a crash pings its `/fail` address straight away. If runs stop for any reason (the scheduler, the token, GitHub, the code), healthchecks.io alerts you.

### Phone

Allow ntfy through your iOS Focus modes so priority alerts break through silent mode.

## Tuning

Edit [`config/settings.toml`](config/settings.toml) on GitHub (the pencil icon works on a phone) and commit. The next run uses it. A mistake in the file fails the run with a clear message in the Actions log, and the dead man's switch tells you.

| Setting | Default | Effect |
| --- | --- | --- |
| `watchlist` | microsoft, fortinet, cisco, ivanti, citrix, palo alto | Vendors and products you care about. Matches score higher. |
| `mute` | | Phrases you never want to hear about, matched in headlines |
| `max_alerts` | 5 | Separate urgent alerts per run. Any more arrive as one combined alert. |
| `digest_max` | 15 | Most items listed in the morning digest |
| `digest_hour` | 7 | Hour of the morning digest |
| `min_score` | 4 | Digest threshold for UK-linked stories |
| `global_min` | 6 | Digest threshold for non-UK stories |
| `urgent_min` | 9 | Score for an immediate alert |
| `pub_urgent` | 7 | Immediate alert threshold for UK public sector |
| `uk_outage_urgent` | 6 | Immediate alert threshold for UK-affecting outages |
| `social_min` | 3 | Reports about one provider in an hour before an early warning |
| `slow_seconds` | 5 | A service check slower than this, twice running, counts as slow |
| `max_age_hours` | 48 | Items older than this are ignored |
| `escalate_sources` | 4 | Sources an alerted story needs before an escalating notice |

If alerts are too noisy, raise `urgent_min` or `social_min`, add phrases to `mute`, or trim broad watchlist terms such as `microsoft`. Sources are added or removed in [`config/sources.toml`](config/sources.toml); a new source is recorded silently on its first run.

## Running costs

- **GitHub Actions:** a private repo gets 2,000 free minutes a month. Each run is billed as one minute, so every 30 minutes uses about 1,440. Don't run more often unless the repo is public.
- **ntfy, healthchecks.io, Bluesky, Cloudflare Radar, cron-job.org and the public feeds:** free.
- **Claude summaries:** optional. Set a monthly spend limit in the Claude Console if you use them.

## Troubleshooting

**No runs.** Check the cron-job.org job's history. A 401 or 403 means the GitHub token has expired or lost access: create a new one and update the job's `Authorization` header.

**A source keeps failing.** The morning health line lists it. Check the `Run cyber watch` step for `WARNING` lines. A 403 usually means the site blocks cloud servers.

**The run fails with "configuration".** A setting in `config/` is misspelt or has the wrong type. The log says which.

**Re-run vs Run workflow.** "Re-run" repeats an old run with the code as it was at the time. Use **Run workflow** to test changes.

**Starting fresh.** Delete the `state-` caches under **Actions > Caches**. The next run records everything silently and sends nothing.

## Development

Requires Python 3.11 or later.

```sh
pip install -e ".[dev]"
python -m cyber_watch --dry-run     # fetch everything, print notifications instead of sending
pytest                              # tests
ruff check . && ruff format --check .
mypy
```

The code lives in [`src/cyber_watch`](src/cyber_watch):

| Module | Responsibility |
| --- | --- |
| `config.py` | Loading and validating `config/`, reading secrets from the environment |
| `sources/` | Fetching feeds, APIs, social posts and service checks (network only) |
| `rules.py` | The patterns and scores that decide what matters |
| `classify.py` | Turning one feed entry into a scored item, or a resolution |
| `collect.py` | Turning a run's fetched data into new items and early warnings |
| `stories.py` | Merging items into stories and deciding their alert level |
| `alerts.py` | Urgent alerts and follow-ups |
| `digest.py` | The morning digest |
| `health.py` | Broken-feed warnings and the dead man's switch |
| `store.py` | The SQLite state and its migrations |
| `app.py` | One run, with every dependency passed in |

The scenario tests in [`tests/test_scenarios.py`](tests/test_scenarios.py) replay real headlines and alerts and compare every notification with a snapshot. If you change alerting on purpose, regenerate them with `UPDATE_SNAPSHOTS=1 pytest tests/test_scenarios.py` and review the diff.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the standards changes are held to.

### Clerk of Works

[Clerk of Works](https://clerk-of-works-org.github.io/clerk-of-works/) checks changes for mistakes that AI agents often make, such as leaked keys or weakened tests. It runs while Claude Code works, at each commit and push made in a set-up clone, and in the `clerk` workflow on every pull request.

Git does not share hooks, so run this once in each new clone, including each new cloud session:

```sh
pip install clerk-of-works==0.11.0
clerk init
clerk doctor
```

Without it, commits are not checked locally, but the pull request still is. A failing check only stops a merge once the `clerk` check is required on `main`. Its settings are in `.clerk/config.toml`, which only a person changes.

## Limitations

- Service checks run from GitHub's US servers, so a UK-only problem may not show.
- Ransomware claims are unverified criminal claims and are labelled as early warnings.
- Stories describing the same incident in very different words can arrive as two alerts.
- A "Resolved" notice matches by provider: if one provider has two incidents at once, the first one resolved closes the alert.
- Digital Health and Jisc block cloud servers, so they aren't checked directly.

## Licence

[MIT](LICENSE)
