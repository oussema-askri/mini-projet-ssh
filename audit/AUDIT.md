# Audit statique du code (bandit)

Outil : **bandit 1.9.4** (Python 3.13). Configuration : `pyproject.toml`
(section `[tool.bandit]`, répertoire `tests/` exclu de l'audit principal).

Commande :

```powershell
python -m bandit -r sshdetect report.py -c pyproject.toml
```

## Fichiers conservés

| Fichier | Contenu |
|---|---|
| `bandit_1_initial.txt` | premier passage, avant traitement : 2 alertes *Low* |
| `bandit_2_final.txt` / `.json` | passage final : **0 problème**, 2 faux positifs justifiés (`#nosec B105`) |
| `bandit_3_tests.txt` | passage informatif sur `tests/` : uniquement B101 (`assert`) |

## Traitement de chaque alerte

| Alerte | Emplacement | Décision | Justification |
|---|---|---|---|
| B105 `hardcoded_password_string` (Low / Medium) | `sshdetect/models.py` — `FAILED_PASSWORD = "failed_password"` | **Justifiée** (`# nosec B105` ciblé, commentaire dans le code) | bandit signale toute chaîne affectée à un nom contenant « password ». Il s'agit de l'identifiant d'un *type d'événement* imposé par le sujet, pas d'un secret. Renommer l'énumération pour contourner l'heuristique nuirait à la lisibilité. Le `nosec` est restreint à la règle B105 et à la ligne. |
| B105 `hardcoded_password_string` (Low / Medium) | `sshdetect/models.py` — `FAILED_PASSWORD_INVALID_USER = "failed_password_invalid_user"` | **Justifiée** | même raison. |
| B104 `hardcoded_bind_all_interfaces` | `tests/test_detectors.py` (IP fictive `0.0.0.0` dans un test) | **Corrigée** | remplacée par `192.0.2.1` (plage réservée à la documentation, RFC 5737). |
| B101 `assert_used` (×151) | `tests/` | **Justifiée** | `assert` est le mécanisme normal de pytest ; il n'est jamais utilisé dans le code de production (où il serait supprimé par `python -O`). C'est pourquoi `tests/` est exclu de l'audit principal. |

## Vérifications complémentaires (bonnes pratiques du sujet)

* Aucun appel à `eval`, `exec`, `compile`, `pickle`, `os.system` ni au module
  `subprocess` (vérifié par recherche dans le code).
* Aucun secret ni chemin absolu dans le code : le journal est un argument
  obligatoire ; le répertoire de sortie par défaut est relatif et modifiable.
* Entrées de la ligne de commande validées (bornes, NaN/inf, existence et
  nature du fichier, taille maximale).
* Données des logs considérées comme hostiles : échappement Markdown/HTML et
  neutralisation des caractères de contrôle (voir `sshdetect/document.py`).
* Expressions régulières ancrées et lignes bornées à 8 Kio (pas de coût
  disproportionné sur une ligne forgée).
