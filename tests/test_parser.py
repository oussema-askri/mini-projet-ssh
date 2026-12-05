"""Tests de l'étape 1 : parsing et modélisation."""

from __future__ import annotations

import dataclasses
import inspect
from datetime import datetime

import pytest

from sshdetect.models import EventType, LogEntry
from sshdetect.parser import LogParser, read_lines

HDR = "Dec 10 06:55:46 LabSZ sshd[24200]: "


def parse_one(message: str, header: str = HDR) -> LogEntry | None:
    return LogParser().parse_line(header + message)


# ------------------------------------------------------ un test par type
def test_failed_password_existing_user():
    entry = parse_one("Failed password for root from 112.95.230.3 port 39622 ssh2")
    assert entry is not None
    assert entry.event_type is EventType.FAILED_PASSWORD
    assert entry.ip == "112.95.230.3"
    assert entry.username == "root"
    assert entry.port == 39622
    assert entry.pid == 24200
    assert entry.timestamp == datetime(2024, 12, 10, 6, 55, 46)


def test_failed_password_invalid_user():
    entry = parse_one(
        "Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2"
    )
    assert entry.event_type is EventType.FAILED_PASSWORD_INVALID_USER
    assert entry.username == "webmaster"
    assert entry.ip == "173.234.31.186"


def test_accepted_password():
    entry = parse_one("Accepted password for fztu from 119.137.62.142 port 49116 ssh2")
    assert entry.event_type is EventType.ACCEPTED
    assert entry.username == "fztu"
    assert entry.method == "password"


def test_accepted_publickey_with_fingerprint():
    entry = parse_one(
        "Accepted publickey for deploy from 10.0.0.5 port 50000 ssh2: RSA SHA256:abcdef"
    )
    assert entry.event_type is EventType.ACCEPTED
    assert entry.method == "publickey"


def test_invalid_user():
    entry = parse_one("Invalid user webmaster from 173.234.31.186")
    assert entry.event_type is EventType.INVALID_USER
    assert entry.username == "webmaster"
    assert entry.port is None


def test_failed_none_is_other_method():
    entry = parse_one("Failed none for invalid user admin from 5.188.10.180 port 52631 ssh2")
    assert entry.event_type is EventType.FAILED_OTHER_METHOD
    assert not entry.event_type.is_auth_failure


def test_break_in_attempt():
    entry = parse_one(
        "reverse mapping checking getaddrinfo for ns.example.com [173.234.31.186] "
        "failed - POSSIBLE BREAK-IN ATTEMPT!"
    )
    assert entry.event_type is EventType.BREAK_IN_ATTEMPT
    assert entry.ip == "173.234.31.186"
    assert entry.username is None


def test_no_identification_string():
    entry = parse_one("Did not receive identification string from 123.235.32.19")
    assert entry.event_type is EventType.NO_IDENTIFICATION
    assert entry.ip == "123.235.32.19"


def test_message_repeated_counts_all_occurrences():
    entry = parse_one(
        "message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]"
    )
    assert entry.event_type is EventType.FAILED_PASSWORD
    assert entry.count == 5


def test_username_with_extra_spaces_is_normalised():
    entry = parse_one("Failed password for invalid user  0101 from 5.188.10.180 port 36279 ssh2")
    assert entry.username == "0101"


def test_ipv6_source_is_supported():
    entry = parse_one("Failed password for root from 2001:db8::1 port 22 ssh2")
    assert entry.ip == "2001:db8::1"


# ------------------------------------------------------- lignes mal formées
@pytest.mark.parametrize(
    "line",
    [
        "n'importe quoi",
        "",
        "Foo 10 06:55:46 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Feb 30 06:55:46 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 999.1.1.1 port 22 ssh2",
        "Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 1.2.3.4 port 70000 ssh2",
        "Dec 10 06:55:46 LabSZ sshd[1]: " + "A" * 10_000,
    ],
)
def test_malformed_line_is_ignored_and_counted(line):
    parser = LogParser()
    assert parser.parse_line(line) is None
    assert parser.stats.lines_malformed == 1
    assert parser.stats.lines_ignored == 1
    assert parser.stats.lines_recognized == 0


def test_irrelevant_sshd_line_is_ignored_but_not_malformed():
    parser = LogParser()
    assert parser.parse_line(HDR + "pam_unix(sshd:auth): check pass; user unknown") is None
    assert parser.stats.lines_irrelevant == 1
    assert parser.stats.lines_malformed == 0


def test_other_process_is_ignored():
    parser = LogParser()
    line = "Dec 10 06:55:46 LabSZ cron[42]: Failed password for root from 1.2.3.4 port 22 ssh2"
    assert parser.parse_line(line) is None
    assert parser.stats.lines_irrelevant == 1


# ---------------------------------------------------------------- comptage
def test_counters_on_file(sample_log):
    parser = LogParser()
    entries = list(parser.parse_file(sample_log))
    stats = parser.stats
    assert stats.lines_read == 8
    assert stats.lines_recognized == 5 == len(entries)
    assert stats.lines_ignored == 3
    assert stats.lines_malformed == 2  # ligne libre + ligne vide
    assert stats.lines_irrelevant == 1  # pam_unix
    assert stats.lines_read == stats.lines_recognized + stats.lines_ignored
    assert stats.events_by_type[EventType.ACCEPTED] == 1


def test_reset_clears_counters(sample_log):
    parser = LogParser()
    list(parser.parse_file(sample_log))
    parser.reset()
    assert parser.stats.lines_read == 0


# --------------------------------------------- année, générateur, modèle
def test_year_rolls_over_from_december_to_january():
    parser = LogParser(year=2024)
    dec = parser.parse_line("Dec 31 23:59:59 h sshd[1]: Invalid user a from 1.2.3.4")
    jan = parser.parse_line("Jan  1 00:00:05 h sshd[1]: Invalid user b from 1.2.3.4")
    assert dec.timestamp.year == 2024
    assert jan.timestamp.year == 2025
    assert jan.timestamp > dec.timestamp


def test_year_must_be_reasonable():
    with pytest.raises(ValueError):
        LogParser(year=1800)


def test_parse_file_is_lazy(sample_log):
    parser = LogParser()
    iterator = parser.parse_file(sample_log)
    assert inspect.isgenerator(iterator)
    assert parser.stats.lines_read == 0  # rien n'est lu avant consommation
    next(iterator)
    assert parser.stats.lines_read == 1


def test_read_lines_is_a_generator(sample_log):
    assert inspect.isgenerator(read_lines(sample_log))


def test_invalid_utf8_does_not_crash(tmp_path):
    path = tmp_path / "bin.log"
    path.write_bytes(
        b"Dec 10 06:55:46 h sshd[1]: Invalid user \xff\xfe from 1.2.3.4\n"
    )
    entries = list(LogParser().parse_file(path))
    assert len(entries) == 1


def test_log_entry_is_immutable():
    entry = parse_one("Invalid user x from 1.2.3.4")
    with pytest.raises(dataclasses.FrozenInstanceError):
        entry.ip = "5.6.7.8"
