# Contributing

Thanks for helping. This project alerts people to incidents they may need to act on, so a wrong alert, or a missed one, matters. Changes are held to these standards.

## Workflow

1. Branch from `main`. Never push straight to `main`.
2. Make one logical change per pull request, with tests.
3. Run the checks locally, then open a pull request. CI must pass before merging.

```sh
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

## Code

- **Typed.** `mypy --strict` must pass. No `Any` where a real type is possible.
- **Formatted and linted** with ruff, using the settings in `pyproject.toml`.
- **Pure where possible.** Network code lives in `sources/`; everything else takes data in and returns data, so it can be tested without a network.
- **Dependencies passed in.** `app.run_once` receives its store, fetched data, notifier and lookups. Don't reach for globals or environment variables outside `config.py`.
- **Named constants** for thresholds and windows. Settings a user might change belong in `config/settings.toml`.
- **Logging, not print,** except for the console notifier.
- **Comments explain why,** not what.

## Alerting changes

- Add a test for the case that prompted the change, using the real headline or status text where you can.
- Snapshot tests in `tests/test_scenarios.py` must keep passing. If a change to alerting is intended, regenerate with `UPDATE_SNAPSHOTS=1 pytest tests/test_scenarios.py` and explain the diff in the pull request.
- Prefer rules that fix a class of problem over rules that match one headline.

## Database

The schema is versioned in `store.py`. Never edit a released migration: add a new step to `MIGRATIONS`, and test upgrading a database from the previous version.

## Writing

User-facing text (alerts, the digest, docs) uses UK English, plain words and short sentences.

## Security

Never commit secrets, tokens or topic names. See [SECURITY.md](SECURITY.md) to report a vulnerability.
