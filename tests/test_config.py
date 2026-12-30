"""Configuration loading and validation."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from cyber_watch.config import ConfigError, Secrets, load_config

from .conftest import REPO


@pytest.fixture
def config_dir(tmp_path: Path) -> Path:
    shutil.copytree(REPO / "config", tmp_path / "config")
    return tmp_path / "config"


def test_shipped_config_loads() -> None:
    config = load_config(REPO / "config", env={})
    assert config.alerts.watchlist[0] == "microsoft"
    assert any(f.kind == "status" and f.dep == "m365" for f in config.feeds)
    assert {p.dep for p in config.probes} >= {"m365", "govuk", "nhs"}
    assert config.govuk_pages[0].dep == "hmrc"


def test_unknown_setting_is_rejected(config_dir: Path) -> None:
    path = config_dir / "settings.toml"
    path.write_text(path.read_text() + "\n[thresholds.extra]\n", "utf-8")
    with pytest.raises(ConfigError, match="unknown setting"):
        load_config(config_dir, env={})


def test_typo_in_a_setting_name_is_rejected(config_dir: Path) -> None:
    path = config_dir / "settings.toml"
    path.write_text(path.read_text().replace("max_alerts", "max_alert"), "utf-8")
    with pytest.raises(ConfigError, match="max_alert"):
        load_config(config_dir, env={})


def test_status_feed_needs_a_provider(config_dir: Path) -> None:
    path = config_dir / "sources.toml"
    path.write_text(
        path.read_text() + '\n[[feeds]]\nname = "X"\nurl = "https://x"\nkind = "status"\n', "utf-8"
    )
    with pytest.raises(ConfigError, match="dep"):
        load_config(config_dir, env={})


def test_invalid_toml_is_reported(config_dir: Path) -> None:
    (config_dir / "settings.toml").write_text("[alerts\n", "utf-8")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(config_dir, env={})


def test_watchlist_and_mute_are_normalised(config_dir: Path) -> None:
    path = config_dir / "settings.toml"
    text = path.read_text().replace("mute = []", 'mute = [" Patch Tuesday "]')
    path.write_text(text, "utf-8")
    assert load_config(config_dir, env={}).alerts.mute == ("patch tuesday",)


def test_secrets_come_from_the_environment() -> None:
    secrets = Secrets.from_env(
        {
            "NTFY_TOPIC": " abc ",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_REPOSITORY": "me/repo",
            "HEALTHCHECK_URL": "",
        }
    )
    assert secrets.ntfy_topic == "abc"
    assert secrets.github_actions_url == "https://github.com/me/repo/actions"
    assert secrets.healthcheck_url is None
