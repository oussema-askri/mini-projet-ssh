"""sshdetect — détection d'attaques par force brute dans des journaux SSH."""

from .detectors import (
    BruteForceDetector,
    CompromiseDetector,
    Detector,
    StreamingDetector,
    UserEnumerationDetector,
)
from .engine import DetectionEngine, sort_alerts
from .models import Alert, EventType, LogEntry, Severity
from .parser import DEFAULT_YEAR, LogParser, ParserStats, read_lines

__all__ = [
    "DEFAULT_YEAR",
    "Alert",
    "BruteForceDetector",
    "CompromiseDetector",
    "DetectionEngine",
    "Detector",
    "EventType",
    "LogEntry",
    "LogParser",
    "ParserStats",
    "Severity",
    "StreamingDetector",
    "UserEnumerationDetector",
    "read_lines",
    "sort_alerts",
]

__version__ = "1.0.0"
