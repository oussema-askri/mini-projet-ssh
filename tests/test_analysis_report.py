"""Tests de l'étape 3 : pandas, graphiques, intégrité, rapport, JSON, ML."""

from __future__ import annotations

import hashlib
import json

import pytest

from conftest import failures, make_entry
from sshdetect.analysis import compute_statistics, entries_to_dataframe, make_charts
from sshdetect.document import (
    Code,
    Document,
    Paragraph,
    Table,
    md_escape,
    render_html,
    render_markdown,
    strip_control,
)
from sshdetect.exporters import alerts_to_json, export_alerts_json
from sshdetect.integrity import sha256_file
from sshdetect.models import Alert, EventType, Severity
from sshdetect.reporting import AnalysisConfig, analyse, metadata, write_reports


def sample_entries():
    return (
        failures(6, ip="198.51.100.1", username="root")
        + failures(2, ip="198.51.100.2", username="admin", start=3600)
        + [make_entry(EventType.FAILED_PASSWORD_INVALID_USER, 7200, ip="198.51.100.2",
                      username="oracle", count=2)]
        + [make_entry(EventType.ACCEPTED, 7300, ip="192.0.2.10", username="alice")]
    )


# ------------------------------------------------------------------ pandas
def test_dataframe_has_one_row_per_event():
    df = entries_to_dataframe(sample_entries())
    assert len(df) == 10
    assert set(df.columns) >= {"timestamp", "event_type", "ip", "username", "count"}


def test_statistics():
    stats = compute_statistics(entries_to_dataframe(sample_entries()), top_n=10)
    assert stats.total_failures == 10  # 6 + 2 + 2 (message répété)
    assert stats.invalid_failures == 2
    assert stats.invalid_ratio == pytest.approx(0.2)
    assert list(stats.top_ips["ip"]) == ["198.51.100.1", "198.51.100.2"]
    assert list(stats.top_ips["echecs"]) == [6, 4]
    assert stats.top_users.iloc[0]["username"] == "root"
    assert stats.hourly.loc[10, "total"] == 6  # BASE_TIME = 10:00
    assert stats.hourly.loc[12, "invalide"] == 2
    assert len(stats.hourly) == 24
    assert stats.accepted == 1
    assert stats.root_share == pytest.approx(0.6)


def test_top_n_is_respected():
    entries = [e for i in range(15) for e in failures(1, ip=f"198.51.100.{i}")]
    stats = compute_statistics(entries_to_dataframe(entries), top_n=10)
    assert len(stats.top_ips) == 10


def test_charts_are_written(tmp_path):
    stats = compute_statistics(entries_to_dataframe(sample_entries()))
    charts = make_charts(stats, tmp_path / "fig")
    assert set(charts) == {"top_ips", "hourly", "top_users"}
    for path in charts.values():
        assert path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


# --------------------------------------------------------------- intégrité
def test_sha256_matches_hashlib(tmp_path):
    path = tmp_path / "f.bin"
    data = b"x" * 200_000  # plusieurs blocs
    path.write_bytes(data)
    assert sha256_file(path, chunk_size=4096) == hashlib.sha256(data).hexdigest()


# ------------------------------------------------- rapport et échappement
def test_markdown_and_html_escape_attacker_controlled_text():
    evil = "<script>alert(1)</script> | **x** \x1b[31m"
    doc = Document("t").add(Paragraph(evil), Table(["a"], [[evil]]))
    md = render_markdown(doc)
    html_out = render_html(render_doc := doc.add(Table(["c"], [[Code(evil)]])))
    assert "<script>" not in md and "<script>" not in html_out
    # dans un code Markdown, le HTML est littéral mais | doit être échappé (tableaux GFM)
    assert r"`<script>alert(1)</script> \| **x** ?[31m`" in render_markdown(render_doc)
    assert "&lt;script&gt;" in html_out
    assert "\x1b" not in md and "\x1b" not in html_out
    assert md_escape("a|b") == "a\\|b"
    assert strip_control("a\x1b[0mb") == "a?[0mb"


def test_full_pipeline_on_sample_log(sample_log, tmp_path):
    config = AnalysisConfig(threshold=1, window_minutes=10, min_users=1, year=2024)
    out = tmp_path / "out"
    out.mkdir()
    result = analyse(sample_log, config, out)
    md_path, html_path = write_reports(result, out)
    md = md_path.read_text(encoding="utf-8")
    assert result.sha256_before in md
    assert result.integrity_ok
    assert "Alertes classées par sévérité" in md
    assert "Recommandations" in md
    assert md.count("![") == 3  # trois graphiques
    assert html_path.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert str(tmp_path) not in md  # aucun chemin absolu divulgué
    assert metadata(result)["counters"]["lines_read"] == 8


# ------------------------------------------------------------------- JSON
def test_json_export_roundtrip(tmp_path):
    alert = Alert(Severity.HIGH, "BRUTE_FORCE", "198.51.100.1", 12,
                  make_entry(EventType.FAILED_PASSWORD, 0).timestamp,
                  make_entry(EventType.FAILED_PASSWORD, 60).timestamp, "desc « é »")
    path = export_alerts_json([alert], tmp_path / "a.json", {"sha256": "abc"})
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["alert_count"] == 1
    assert data["alerts"][0]["severity"] == "HIGH"
    assert data["alerts"][0]["duration_seconds"] == 60
    assert data["metadata"]["sha256"] == "abc"
    assert "é" in alerts_to_json([alert])  # pas d'échappement ASCII


# --------------------------------------------------------------------- ML
def test_isolation_forest_flags_outlier():
    pytest.importorskip("sklearn")
    from sshdetect.ml import IsolationForestDetector, compare

    entries = []
    for i in range(30):  # 30 IP « normales » : 1 échec chacune
        entries += failures(1, ip=f"198.51.100.{i}", start=i * 100)
    entries += failures(400, every=1, ip="203.0.113.66", username="root")  # anomalie nette
    detector = IsolationForestDetector()
    alerts = detector.detect(entries)
    assert "203.0.113.66" in {a.ip for a in alerts}
    assert detector.scores.idxmax() == "203.0.113.66"
    comparison = compare([], alerts)
    assert "203.0.113.66" in comparison.only_ml
