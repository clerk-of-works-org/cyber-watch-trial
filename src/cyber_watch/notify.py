"""Sending notifications: to ntfy, or to the console for dry runs."""

from __future__ import annotations

import logging
import sys
import time
from typing import Any, Protocol, TextIO

from .http import Http
from .models import Notification

log = logging.getLogger(__name__)

TITLE_LIMIT = 250
MESSAGE_LIMIT = 3900
MAX_ACTIONS = 3  # ntfy shows at most three buttons
ATTEMPTS = 2
RETRY_DELAY = 2.0


class Notifier(Protocol):
    def send(self, notification: Notification) -> bool:
        """Deliver a notification. True if it was accepted."""
        ...


def _actions(notification: Notification) -> list[tuple[str, str]]:
    return [(label, url) for label, url in notification.actions if url][:MAX_ACTIONS]


class NtfyNotifier:
    """Publishes through ntfy's JSON API, which copes with any characters in the text."""

    def __init__(
        self, http: Http, server: str, topic: str, retry_delay: float = RETRY_DELAY
    ) -> None:
        self.http = http
        self.url = server.rstrip("/") + "/"
        self.topic = topic
        self.retry_delay = retry_delay

    def payload(self, notification: Notification) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "topic": self.topic,
            "title": notification.title[:TITLE_LIMIT],
            "message": notification.message[:MESSAGE_LIMIT],
            "priority": notification.priority,
            "tags": list(notification.tags),
        }
        if notification.click:
            payload["click"] = notification.click
        if actions := _actions(notification):
            payload["actions"] = [
                {"action": "view", "label": label, "url": url} for label, url in actions
            ]
        return payload

    def send(self, notification: Notification) -> bool:
        payload = self.payload(notification)
        for attempt in range(1, ATTEMPTS + 1):
            try:
                response = self.http.post(self.url, json=payload, timeout=20, check=False)
                if response.status_code < 300:
                    return True
                log.warning("ntfy: HTTP %s", response.status_code)
            except Exception as e:
                log.warning("ntfy: %s", e)
            if attempt < ATTEMPTS:
                time.sleep(self.retry_delay)
        return False


class ConsoleNotifier:
    """Prints notifications instead of sending them: used when no ntfy topic is set."""

    def __init__(self, stream: TextIO = sys.stdout) -> None:
        self.stream = stream

    def send(self, notification: Notification) -> bool:
        buttons = "".join(f"\n  [{label}] {url}" for label, url in _actions(notification))
        tags = ",".join(notification.tags)
        self.stream.write(
            f"\n[NOTIFY p{notification.priority}] {notification.title} ({tags})\n"
            f"{notification.message}{buttons}\n"
        )
        return True
