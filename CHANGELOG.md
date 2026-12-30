# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

### Added
- **Clerk of Works 0.11.0** checks changes made by AI agents and people: in Claude Code as it works, in git hooks, and on every pull request in a new `clerk` workflow.

## [4.0.0] - 2026-12-14

### Added
- **Resolved notices.** When a provider's status page says an outage you were alerted to is over, you get a low-priority "Resolved" notice with how long it lasted.
- **Escalating notices.** One notice when an alerted story spreads to 4 or more sources (and at least 2 more than when it alerted).
- **Dead man's switch.** Set `HEALTHCHECK_URL` to have each run ping healthchecks.io, and each crash ping its failure address.
- **New sources:** Microsoft 365, Google Workspace, Jira, Confluence and Webex status pages; HMRC service availability notes from GOV.UK; a UK news search for failures of 999 and NHS 111, air traffic control, the power network, rail signalling and payment systems.
- **Settings file.** `config/settings.toml` for the watchlist, thresholds and a new mute list, editable from a phone. `config/sources.toml` lists every source.
- Configuration is validated, so a typo fails the run with a clear message.
- `python -m cyber_watch --dry-run` prints notifications instead of sending them.
- Test suite of 76 tests, including snapshot tests replaying real headlines; CI running ruff, mypy (strict) and pytest on Python 3.11 to 3.13; Dependabot.
- MIT licence, contributing guide and security policy.

### Changed
- Restructured from one script into a typed, tested Python package (`src/cyber_watch`). Alerting behaviour is unchanged: the snapshot tests confirm every alert, digest, priority, tag and button matches 3.x for the recorded scenarios.
- The workflow runs `pip install .` and `python -m cyber_watch`. The watchlist moved from the workflow into `config/settings.toml`.
- Status page entries are tracked per update rather than per incident, so resolutions are seen. Existing status pages are re-baselined silently on the first run after upgrading.
- The state database is versioned and upgraded in place. Existing state is kept.
- Logging uses the standard `logging` module.

### Removed
- `cyber_watch.py` and `requirements.txt`, replaced by the package and `pyproject.toml`.
- The unused Jisc page checker. Jisc blocks cloud servers.
- Tuning through workflow environment variables. Use `config/settings.toml`.

## [3.0.0] - 2026-12-14

The single-file `cyber_watch.py`: parallel fetching of about 60 sources, story merging, UK public sector scoring, core provider outage rules, early warnings from social posts and service checks, and the morning digest.
