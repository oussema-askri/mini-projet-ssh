"""Tests de la ligne de commande (validation des entrées) et du mode suivi."""

from __future__ import annotations

import json
import threading
import time

import pytest

from sshdetect.cli import build_arg_parser, main
from sshdetect.follow import follow

FAIL = "Dec 10 10:00:{:02d} LabSZ sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2\n"


# ------------------------------------------------------------- argparse
def test_defaults(sample_log):
    args = build_arg_parser().parse_args([str(sample_log)])
    assert (args.threshold, args.window, args.users) == (5, 10, 5)


@pytest.mark.parametrize(
    "extra",
    [
        ["--threshold", "0"],
        ["--threshold", "abc"],
        ["--threshold", "1e3"],
        ["--window", "-5"],
        ["--window", "nan"],
        ["--window", "inf"],
        ["--users", "0"],
        ["--year", "1800"],
        ["--top", "1000"],
    ],
)
def test_invalid_values_are_rejected(sample_log, extra, capsys):
    with pytest.raises(SystemExit) as exc:
        build_arg_parser().parse_args([str(sample_log), *extra])
    assert exc.value.code == 2
    assert "error" in capsys.readouterr().err


def test_missing_file_is_rejected(tmp_path):
    with pytest.raises(SystemExit):
        build_arg_parser().parse_args([str(tmp_path / "absent.log")])


def test_directory_is_rejected_as_logfile(tmp_path):
    with pytest.raises(SystemExit):
        build_arg_parser().parse_args([str(tmp_path)])


def test_output_must_not_be_a_file(sample_log):
    with pytest.raises(SystemExit):
        build_arg_parser().parse_args([str(sample_log), "--output", str(sample_log)])


def test_main_writes_report_and_json(sample_log, tmp_path, capsys):
    out = tmp_path / "rapport"
    code = main([str(sample_log), "-t", "1", "-u", "1", "-o", str(out), "--json"])
    assert code == 0
    assert (out / "rapport.md").exists() and (out / "rapport.html").exists()
    data = json.loads((out / "alertes.json").read_text(encoding="utf-8"))
    assert data["alert_count"] >= 1
    assert "SHA-256" in capsys.readouterr().out


# --------------------------------------------------------------- tail -f
def test_follow_yields_appended_lines_and_buffers_partial_ones(tmp_path):
    path = tmp_path / "live.log"
    path.write_text("ancienne ligne\n", encoding="utf-8")

    def writer():
        time.sleep(0.1)
        with path.open("a", encoding="utf-8") as handle:
            handle.write("ligne 1\nlig")
            handle.flush()
            time.sleep(0.15)
            handle.write("ne 2\n")

    thread = threading.Thread(target=writer)
    thread.start()
    lines = list(follow(path, poll_interval=0.02, idle_timeout=0.6))
    thread.join()
    assert lines == ["ligne 1", "ligne 2"]  # démarre à la fin, ligne partielle recomposée


def test_follow_from_start_and_truncation(tmp_path):
    path = tmp_path / "live.log"
    path.write_text("a\nb\n", encoding="utf-8")
    collected = []

    def truncate_later():
        time.sleep(0.15)
        path.write_text("c\n", encoding="utf-8")  # troncature (copytruncate)

    thread = threading.Thread(target=truncate_later)
    thread.start()
    for line in follow(path, poll_interval=0.02, from_start=True, idle_timeout=0.6):
        collected.append(line)
    thread.join()
    assert collected == ["a", "b", "c"]


def test_follow_mode_raises_live_alerts(tmp_path, capsys):
    path = tmp_path / "live.log"
    path.write_text("", encoding="utf-8")

    def attacker():
        time.sleep(0.1)
        with path.open("a", encoding="utf-8") as handle:
            for second in range(6):
                handle.write(FAIL.format(second))
                handle.flush()

    thread = threading.Thread(target=attacker)
    thread.start()
    code = main([str(path), "--follow", "--interval", "0.05", "--idle-timeout", "0.6"])
    thread.join()
    out = capsys.readouterr().out
    assert code == 0
    assert "seuil force brute franchi" in out
    assert "[ALERTE MEDIUM] BRUTE_FORCE 203.0.113.5" in out
    assert "Lignes lues : 6" in out
