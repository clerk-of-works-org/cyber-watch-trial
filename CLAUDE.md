# Working on this repository

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for every change, however small. In short:

- Work on a branch and open a pull request. Never push to `main`.
- Before committing, run: `ruff check . && ruff format --check . && mypy && pytest`.
- Every alerting change gets a test built from the real headline or status text that prompted it.
- Snapshot changes in `tests/snapshots/` must be intended and explained in the pull request.
- Never edit a released database migration; add a new step.
- Settings a user might change go in `config/settings.toml`; sources go in `config/sources.toml`.
- Update `CHANGELOG.md` and, where behaviour changes, `README.md`.
- UK English, plain words, no em dashes in user-facing text.
- The owner manages this from a phone: keep setup steps doable in the GitHub website.

@AGENTS.md
