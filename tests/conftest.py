"""Fixtures et fabriques partagées par les tests."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from sshdetect.models import EventType, LogEntry

BASE_TIME = datetime(2024, 12, 10, 10, 0, 0)


def make_entry(
    event_type: EventType,
    seconds: float = 0,
    ip: str = "203.0.113.7",
    username: str | None = "root",
    count: int = 1,
) -> LogEntry:
    """Construit un événement à ``BASE_TIME + seconds`` (jeux de tests faits main)."""
    return LogEntry(
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        event_type=event_type,
        ip=ip,
        username=username,
        port=22000,
        method="password",
        count=count,
    )


def failures(n: int, every: float = 10, start: float = 0, **kwargs) -> list[LogEntry]:
    """``n`` échecs de mot de passe espacés de ``every`` secondes."""
    return [
        make_entry(EventType.FAILED_PASSWORD, start + i * every, **kwargs) for i in range(n)
    ]


@pytest.fixture
def sample_log(tmp_path):
    """Petit journal réaliste mêlant lignes reconnues, ignorées et mal formées."""
    content = "\n".join(
        [
            "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for "
            "ns.example.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!",
            "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186",
            "Dec 10 06:55:46 LabSZ sshd[24200]: pam_unix(sshd:auth): check pass; user unknown",
            "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster "
            "from 173.234.31.186 port 38926 ssh2",
            "Dec 10 07:07:38 LabSZ sshd[24206]: Failed password for root from 112.95.230.3 "
            "port 39622 ssh2",
            "Dec 10 07:08:28 LabSZ sshd[24208]: Accepted password for fztu from "
            "119.137.62.142 port 49116 ssh2",
            "",
            "ceci n'est pas une ligne syslog",
        ]
    )
    path = tmp_path / "auth.log"
    path.write_text(content, encoding="utf-8")
    return path
