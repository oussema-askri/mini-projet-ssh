"""Tests de l'étape 2 : détecteurs et moteur (jeux d'événements faits main).

Pour chaque détecteur : cas positif, cas négatif, cas limites autour du seuil.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from conftest import failures, make_entry
from sshdetect.detectors import (
    BruteForceDetector,
    CompromiseDetector,
    Detector,
    UserEnumerationDetector,
)
from sshdetect.engine import DetectionEngine
from sshdetect.models import Alert, EventType, Severity

WINDOW = timedelta(minutes=10)


# ======================================================== BruteForceDetector
class TestBruteForce:
    def detector(self, threshold=5):
        return BruteForceDetector(threshold=threshold, window=WINDOW)

    def test_positive(self):
        alerts = self.detector().detect(failures(8, every=10))
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.rule == "BRUTE_FORCE"
        assert alert.ip == "203.0.113.7"
        assert alert.event_count == 8  # l'incident couvre toute l'attaque
        assert alert.severity is Severity.MEDIUM
        assert alert.end - alert.start == timedelta(seconds=70)

    def test_negative_below_threshold(self):
        assert self.detector().detect(failures(4, every=10)) == []

    def test_limit_exactly_threshold(self):
        assert len(self.detector().detect(failures(5, every=10))) == 1

    def test_limit_window_boundary_inclusive(self):
        # 5 échecs étalés sur exactement 10 min : dans la fenêtre
        events = failures(5, every=150)  # 0, 150, ..., 600 s
        assert len(self.detector().detect(events)) == 1

    def test_limit_just_outside_window(self):
        # 5 échecs étalés sur 10 min 04 s : jamais 5 dans une même fenêtre
        events = failures(5, every=151)
        assert self.detector().detect(events) == []

    def test_successes_and_other_events_are_not_failures(self):
        events = [make_entry(EventType.ACCEPTED, i) for i in range(10)]
        events += [make_entry(EventType.INVALID_USER, i) for i in range(10)]
        events += [make_entry(EventType.FAILED_OTHER_METHOD, i) for i in range(10)]
        assert self.detector().detect(events) == []

    def test_failures_are_counted_per_ip(self):
        events = failures(3, ip="198.51.100.1") + failures(3, ip="198.51.100.2")
        assert self.detector().detect(events) == []

    def test_repeated_message_count_is_honoured(self):
        events = [make_entry(EventType.FAILED_PASSWORD, 0, count=5)]
        assert len(self.detector().detect(events)) == 1

    def test_invalid_user_failures_count(self):
        events = failures(3) + [
            make_entry(EventType.FAILED_PASSWORD_INVALID_USER, 40 + i, username=f"u{i}")
            for i in range(2)
        ]
        assert len(self.detector().detect(events)) == 1

    def test_two_separate_attacks_give_two_alerts(self):
        first = failures(6, every=5)
        second = failures(6, every=5, start=3600)  # une heure plus tard
        alerts = self.detector().detect(first + second)
        assert len(alerts) == 2
        assert all(a.event_count == 6 for a in alerts)

    def test_high_severity_for_large_attack(self):
        alerts = self.detector(threshold=5).detect(failures(20, every=1))
        assert alerts[0].severity is Severity.HIGH

    def test_unsorted_input_is_handled(self):
        events = list(reversed(failures(5, every=10)))
        assert len(self.detector().detect(events)) == 1

    def test_linear_performance_on_large_input(self):
        events = failures(50_000, every=1)  # non quadratique : < 1 s
        alerts = self.detector().detect(events)
        assert alerts[0].event_count == 50_000

    @pytest.mark.parametrize("kwargs", [{"threshold": 0}, {"window": timedelta(0)}])
    def test_invalid_parameters(self, kwargs):
        with pytest.raises(ValueError):
            BruteForceDetector(**kwargs)


# ================================================== UserEnumerationDetector
class TestUserEnumeration:
    def attempts(self, names, ip="203.0.113.9", event_type=EventType.FAILED_PASSWORD_INVALID_USER):
        return [make_entry(event_type, i * 30, ip=ip, username=n) for i, n in enumerate(names)]

    def test_positive(self):
        alerts = UserEnumerationDetector(min_users=3).detect(
            self.attempts(["admin", "oracle", "test", "git"])
        )
        assert len(alerts) == 1
        assert alerts[0].rule == "USER_ENUMERATION"
        assert "4 noms" in alerts[0].description

    def test_negative_same_user_repeated(self):
        alerts = UserEnumerationDetector(min_users=3).detect(self.attempts(["root"] * 50))
        assert alerts == []

    def test_limit_exactly_k_users(self):
        detector = UserEnumerationDetector(min_users=3)
        assert len(detector.detect(self.attempts(["a", "b", "c"]))) == 1

    def test_limit_k_minus_one_users(self):
        detector = UserEnumerationDetector(min_users=3)
        assert detector.detect(self.attempts(["a", "b"])) == []

    def test_users_are_counted_per_ip(self):
        events = self.attempts(["a", "b"], ip="198.51.100.1") + self.attempts(
            ["c", "d"], ip="198.51.100.2"
        )
        assert UserEnumerationDetector(min_users=3).detect(events) == []

    def test_invalid_user_lines_contribute_names(self):
        events = self.attempts(["a", "b", "c"], event_type=EventType.INVALID_USER)
        alerts = UserEnumerationDetector(min_users=3).detect(events)
        assert len(alerts) == 1
        assert alerts[0].event_count == 0  # aucun essai de mot de passe réel

    def test_severity_scales_with_distinct_users(self):
        names = [f"user{i}" for i in range(12)]
        alerts = UserEnumerationDetector(min_users=3).detect(self.attempts(names))
        assert alerts[0].severity is Severity.HIGH


# ======================================================= CompromiseDetector
class TestCompromise:
    def detector(self, min_failures=5):
        return CompromiseDetector(min_failures=min_failures, window=WINDOW)

    def test_positive_success_after_bruteforce(self):
        events = failures(6, every=10) + [make_entry(EventType.ACCEPTED, 70)]
        alerts = self.detector().detect(events)
        assert len(alerts) == 1
        assert alerts[0].severity is Severity.CRITICAL
        assert alerts[0].event_count == 7
        assert alerts[0].rule == "COMPROMISE"

    def test_negative_success_without_failures(self):
        assert self.detector().detect([make_entry(EventType.ACCEPTED, 0)]) == []

    def test_negative_success_from_another_ip(self):
        events = failures(6) + [make_entry(EventType.ACCEPTED, 70, ip="192.0.2.50")]
        assert self.detector().detect(events) == []

    def test_limit_threshold_minus_one(self):
        events = failures(4) + [make_entry(EventType.ACCEPTED, 50)]
        assert self.detector().detect(events) == []

    def test_limit_exactly_threshold(self):
        events = failures(5) + [make_entry(EventType.ACCEPTED, 50)]
        assert len(self.detector().detect(events)) == 1

    def test_failures_outside_previous_window_are_forgotten(self):
        events = failures(6, every=10) + [make_entry(EventType.ACCEPTED, 50 + 601)]
        assert self.detector().detect(events) == []

    def test_one_alert_per_success(self):
        events = failures(6) + [make_entry(EventType.ACCEPTED, 70), make_entry(EventType.ACCEPTED, 80)]
        assert len(self.detector().detect(events)) == 1


# ======================================================== DetectionEngine
class TestEngine:
    def test_alerts_sorted_by_severity_then_date(self):
        events = (
            failures(6, every=5, ip="198.51.100.1")  # MEDIUM à t=0
            + failures(30, every=1, start=-600, ip="198.51.100.2")  # HIGH à t=-600
            + failures(6, every=5, start=1000, ip="198.51.100.3")
            + [make_entry(EventType.ACCEPTED, 1040, ip="198.51.100.3")]  # CRITICAL
        )
        engine = DetectionEngine(
            [BruteForceDetector(5, WINDOW), CompromiseDetector(5, WINDOW)]
        )
        alerts = engine.run(iter(events))  # accepte un simple itérateur
        severities = [a.severity for a in alerts]
        assert severities == sorted(severities, reverse=True)
        assert alerts[0].rule == "COMPROMISE"
        mediums = [a for a in alerts if a.severity is Severity.MEDIUM]
        assert [a.start for a in mediums] == sorted(a.start for a in mediums)

    def test_engine_requires_detectors(self):
        with pytest.raises(ValueError):
            DetectionEngine([])

    def test_engine_is_extensible_with_custom_detector(self):
        class AlwaysOne(Detector):
            rule = "CUSTOM"

            def detect(self, entries):
                entries = list(entries)
                return [
                    Alert(Severity.LOW, self.rule, "192.0.2.1", len(entries),
                          entries[0].timestamp, entries[-1].timestamp, "test")
                ]

        alerts = DetectionEngine([AlwaysOne()]).run(failures(3))
        assert alerts[0].rule == "CUSTOM" and alerts[0].event_count == 3

    def test_streaming_mode_matches_batch_mode(self):
        events = failures(8, every=10) + [make_entry(EventType.ACCEPTED, 90)]
        batch = DetectionEngine([BruteForceDetector(), CompromiseDetector()]).run(events)

        engine = DetectionEngine([BruteForceDetector(), CompromiseDetector()])
        notes: list[str] = []
        engine.start_stream(notifier=notes.append)
        streamed = []
        for event in events:
            streamed += engine.feed(event)
        streamed += engine.flush()
        assert sorted(streamed, key=lambda a: a.rule) == sorted(batch, key=lambda a: a.rule)
        assert any("COMPROMISSION" in n for n in notes)

    def test_abstract_detector_cannot_be_instantiated(self):
        with pytest.raises(TypeError):
            Detector()


def test_alert_rejects_inverted_period():
    entry = make_entry(EventType.FAILED_PASSWORD, 0)
    with pytest.raises(ValueError):
        Alert(Severity.LOW, "X", "1.2.3.4", 1, entry.timestamp,
              entry.timestamp - timedelta(seconds=1), "bad")
