"""Bonus — Export des alertes au format JSON."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from .models import Alert


def alerts_to_json(alerts: Iterable[Alert], metadata: Mapping[str, object] | None = None) -> str:
    alerts = list(alerts)
    payload = {
        "metadata": dict(metadata or {}),
        "alert_count": len(alerts),
        "alerts": [alert.to_dict() for alert in alerts],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def export_alerts_json(
    alerts: Iterable[Alert], path: Path, metadata: Mapping[str, object] | None = None
) -> Path:
    path = Path(path)
    path.write_text(alerts_to_json(alerts, metadata) + "\n", encoding="utf-8")
    return path
