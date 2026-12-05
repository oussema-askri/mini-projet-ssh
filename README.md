# Mini-projet : détection d'attaques par force brute dans des logs SSH

Outil Python qui analyse des journaux d'authentification `sshd`, détecte les
tentatives d'intrusion (force brute, énumération d'utilisateurs, compromission
probable) et produit un rapport pour l'équipe de sécurité.

Données : `data/SSH_2k.log` (jeu SSH du dépôt public Loghub).

## Installation

```powershell
python -m pip install -r requirements.txt
```

## Utilisation

```powershell
python report.py data/SSH_2k.log --threshold 5 --window 10 --users 5
```

| Option | Rôle | Défaut |
|---|---|---|
| `--threshold N` | échecs depuis une même IP dans la fenêtre | 5 |
| `--window T` | fenêtre glissante, en minutes | 10 |
| `--users K` | noms d'utilisateurs distincts essayés par une IP | 5 |
| `--year` | année de référence (absente des logs) | 2024 |
| `--output DIR` | répertoire du rapport | `./rapport` |
| `--json` | export des alertes en JSON (bonus) | — |
| `--ml` | détecteur IsolationForest (bonus) | — |
| `--follow` | suivi continu du fichier, équivalent de `tail -f` (bonus) | — |

## Tests

```powershell
python -m pytest -v
```

## Contenu

| Élément | Description |
|---|---|
| `sshdetect/` | parsing (`LogParser`, `LogEntry`, `EventType`), détecteurs (`Detector`, `BruteForceDetector`, `UserEnumerationDetector`, `CompromiseDetector`), `DetectionEngine`, analyse pandas, graphiques, SHA-256 |
| `report.py` | génère le rapport |
| `tests/` | tests unitaires pytest |
| `rapport/` | rapport généré (`rapport.md`, `rapport.html`, graphiques, `alertes.json`) |
| `audit/` | résultats de bandit et justification des alertes |
| `docs/note_analyse_critique.md` | note d'analyse critique |
