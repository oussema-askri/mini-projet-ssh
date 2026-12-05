# Rapport d'analyse — tentatives d'intrusion SSH

Rapport généré automatiquement par report.py (sshdetect 1.0.0) le 05/12/2026 à 23:44:14 (UTC+01:00).

## 1. Preuve analysée et intégrité

| Élément | Valeur |
|:---|:---|
| Fichier analysé | `SSH_2k.log` |
| Taille | 219,9 Ko (225 216 octets) |
| Empreinte SHA-256 | `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f` |
| Empreinte recalculée après analyse | identique — fichier non modifié |
| Date de l'analyse | 2026-12-05T23:44:14+01:00 |
| Période couverte par les logs | 10/12/2024 06:55:46 → 10/12/2024 11:04:45 |
| Année de référence (absente des logs) | 2024 (choix explicite, passage déc. → janv. géré) |
| Paramètres de détection | N = 5 échecs, T = 10 min, K = 5 utilisateurs distincts |

## 2. Résumé chiffré

- **528** échecs de mot de passe provenant de **23** adresses IP, dont **25,6 %** sur des comptes inexistants.
- **16** alertes : 0 CRITICAL, 5 HIGH, 10 MEDIUM, 1 LOW.
- Source la plus active : `183.62.140.253` avec 286 échecs (54,2 % du total) entre 10:54:29 et 11:04:43.
- **0 compromission(s) probable(s)** : aucune connexion réussie ne fait suite à une rafale d'échecs depuis la même IP.
- **71,6 %** des échecs visent le compte `root`.

### Traitement du fichier

| Compteur | Valeur |
|:---|---:|
| Lignes lues | 2 000 |
| Lignes reconnues (événements d'authentification) | 733 |
| Lignes ignorées | 1 267 |
| — dont non pertinentes (pam\_unix, déconnexions...) | 1 267 |
| — dont mal formées | 0 |
| Durée de l'analyse | 3,83 s |

### Événements par type

| Type d'événement | Code | Occurrences |
|:---|:---|---:|
| Échec mot de passe (utilisateur existant) | `failed_password` | 393 |
| Échec mot de passe (utilisateur invalide) | `failed_password_invalid_user` | 135 |
| Connexion réussie | `accepted` | 1 |
| Utilisateur invalide annoncé | `invalid_user` | 113 |
| Échec autre méthode (none/publickey) | `failed_other_method` | 4 |
| DNS inverse incohérent (POSSIBLE BREAK-IN) | `break_in_attempt` | 85 |
| Connexion sans identification SSH (scan) | `no_identification` | 10 |

Les occurrences tiennent compte des lignes « message repeated N times » de syslog : une telle ligne compte pour N événements.

## 3. Alertes classées par sévérité

Tri par sévérité décroissante puis par date de début. Une alerte de force brute couvre un incident complet : du premier échec de la fenêtre qui a franchi le seuil jusqu'au dernier échec de la rafale.

| Sévérité | Règle | IP | Évén. | Début | Fin | Description |
|:---|:---|:---|---:|:---|:---|:---|
| HIGH | BRUTE\_FORCE | `112.95.230.3` | 26 | 10/12/2024 07:27:52 | 10/12/2024 07:28:51 | 26 échecs de mot de passe en 59 s sur 3 compte(s), principalement « root » |
| HIGH | BRUTE\_FORCE | `103.99.0.122` | 30 | 10/12/2024 09:11:21 | 10/12/2024 09:12:44 | 30 échecs de mot de passe en 1 min 23 s sur 19 compte(s), principalement « admin » |
| HIGH | BRUTE\_FORCE | `187.141.143.180` | 80 | 10/12/2024 09:12:48 | 10/12/2024 09:20:02 | 80 échecs de mot de passe en 7 min 14 s sur 28 compte(s), principalement « root » |
| HIGH | USER\_ENUMERATION | `187.141.143.180` | 80 | 10/12/2024 09:12:48 | 10/12/2024 09:20:02 | 28 noms d'utilisateurs distincts essayés (dont 24 inexistants), ex. : abc, bssh, butter, cyrus, deploy, eoor |
| HIGH | BRUTE\_FORCE | `183.62.140.253` | 286 | 10/12/2024 10:54:29 | 10/12/2024 11:04:43 | 286 échecs de mot de passe en 10 min 14 s sur 10 compte(s), principalement « root » |
| MEDIUM | BRUTE\_FORCE | `5.36.59.76` | 6 | 10/12/2024 07:13:43 | 10/12/2024 07:13:56 | 6 échecs de mot de passe en 13 s sur 1 compte(s), principalement « root » |
| MEDIUM | BRUTE\_FORCE | `123.235.32.19` | 7 | 10/12/2024 07:32:27 | 10/12/2024 07:34:23 | 7 échecs de mot de passe en 1 min 56 s sur 1 compte(s), principalement « root » |
| MEDIUM | BRUTE\_FORCE | `5.188.10.180` | 18 | 10/12/2024 08:24:35 | 10/12/2024 08:26:24 | 18 échecs de mot de passe en 1 min 49 s sur 7 compte(s), principalement « admin » |
| MEDIUM | BRUTE\_FORCE | `106.5.5.195` | 6 | 10/12/2024 08:39:49 | 10/12/2024 08:39:59 | 6 échecs de mot de passe en 10 s sur 1 compte(s), principalement « root » |
| MEDIUM | BRUTE\_FORCE | `185.190.58.151` | 17 | 10/12/2024 09:07:58 | 10/12/2024 09:12:59 | 17 échecs de mot de passe en 5 min 01 s sur 3 compte(s), principalement « admin » |
| MEDIUM | USER\_ENUMERATION | `103.99.0.122` | 46 | 10/12/2024 09:11:20 | 10/12/2024 11:04:45 | 19 noms d'utilisateurs distincts essayés (dont 15 inexistants), ex. : 1234, Management, PlcmSpIp, admin, anonymous, cisco |
| MEDIUM | BRUTE\_FORCE | `60.2.12.12` | 5 | 10/12/2024 10:04:54 | 10/12/2024 10:05:22 | 5 échecs de mot de passe en 28 s sur 1 compte(s), principalement « root » |
| MEDIUM | BRUTE\_FORCE | `119.4.203.64` | 6 | 10/12/2024 10:14:01 | 10/12/2024 10:14:13 | 6 échecs de mot de passe en 12 s sur 1 compte(s), principalement « admin » |
| MEDIUM | USER\_ENUMERATION | `183.62.140.253` | 286 | 10/12/2024 10:54:27 | 10/12/2024 11:04:43 | 10 noms d'utilisateurs distincts essayés (dont 8 inexistants), ex. : 123, 123456, boot, dff, git, oracle |
| MEDIUM | BRUTE\_FORCE | `103.99.0.122` | 16 | 10/12/2024 11:03:39 | 10/12/2024 11:04:45 | 16 échecs de mot de passe en 1 min 06 s sur 12 compte(s), principalement « admin » |
| LOW | USER\_ENUMERATION | `5.188.10.180` | 20 | 10/12/2024 08:24:32 | 10/12/2024 08:26:24 | 7 noms d'utilisateurs distincts essayés (dont 6 inexistants), ex. : 0, 0101, 1234, admin, default, ftp |

### Connexions réussies à vérifier

Toute connexion acceptée doit être confirmée auprès de son titulaire.

| Date | Utilisateur | IP | Méthode | Échecs depuis cette IP (total) |
|:---|:---|:---|:---|---:|
| 10/12/2024 09:32:20 | `fztu` | `119.137.62.142` | password | 0 |

## 4. Analyse statistique

### Top 10 des adresses IP (échecs d'authentification)

| # | Adresse IP | Échecs | dont utilisateurs invalides | Comptes distincts | Premier échec | Dernier échec |
|---:|:---|---:|---:|---:|:---|:---|
| 1 | `183.62.140.253` | 286 | 9 | 10 | 10/12/2024 10:54:29 | 10/12/2024 11:04:43 |
| 2 | `187.141.143.180` | 80 | 29 | 28 | 10/12/2024 09:12:48 | 10/12/2024 09:20:02 |
| 3 | `103.99.0.122` | 46 | 35 | 19 | 10/12/2024 09:11:21 | 10/12/2024 11:04:45 |
| 4 | `112.95.230.3` | 26 | 2 | 3 | 10/12/2024 07:27:52 | 10/12/2024 07:28:51 |
| 5 | `5.188.10.180` | 18 | 17 | 7 | 10/12/2024 08:24:35 | 10/12/2024 08:26:24 |
| 6 | `185.190.58.151` | 17 | 17 | 3 | 10/12/2024 09:07:58 | 10/12/2024 09:12:59 |
| 7 | `123.235.32.19` | 7 | 0 | 1 | 10/12/2024 07:32:27 | 10/12/2024 07:34:23 |
| 8 | `5.36.59.76` | 6 | 0 | 1 | 10/12/2024 07:13:43 | 10/12/2024 07:13:56 |
| 9 | `106.5.5.195` | 6 | 0 | 1 | 10/12/2024 08:39:49 | 10/12/2024 08:39:59 |
| 10 | `119.4.203.64` | 6 | 6 | 1 | 10/12/2024 10:14:01 | 10/12/2024 10:14:13 |

Ces 10 adresses concentrent 94,3 % des échecs.

![Top des adresses IP par nombre d'échecs](figures/top_ips.png)

*Figure 1 — Adresses IP les plus actives (échecs de mot de passe).*

### Répartition horaire des tentatives

| Heure | Échecs (utilisateur existant) | Échecs (utilisateur invalide) | Total |
|:---|---:|---:|---:|
| 06h–07h | 0 | 1 | 1 |
| 07h–08h | 39 | 9 | 48 |
| 08h–09h | 8 | 21 | 29 |
| 09h–10h | 60 | 73 | 133 |
| 10h–11h | 153 | 18 | 171 |
| 11h–12h | 133 | 13 | 146 |

![Répartition horaire des échecs](figures/repartition_horaire.png)

*Figure 2 — Échecs par heure de la journée (heures sans activité incluses).*

### Noms d'utilisateurs les plus ciblés

| # | Utilisateur | Échecs | IP distinctes |
|---:|:---|---:|---:|
| 1 | `root` | 378 | 10 |
| 2 | `admin` | 44 | 6 |
| 3 | `oracle` | 6 | 2 |
| 4 | `support` | 6 | 5 |
| 5 | `test` | 5 | 4 |
| 6 | `uucp` | 5 | 4 |
| 7 | `user` | 4 | 1 |
| 8 | `ftp` | 3 | 3 |
| 9 | `matlab` | 3 | 1 |
| 10 | `1234` | 3 | 2 |

![Noms d'utilisateurs les plus ciblés](figures/top_utilisateurs.png)

*Figure 3 — Comptes visés par les échecs de mot de passe.*

### Proportion d'échecs sur utilisateurs invalides

**25,6 %** des échecs (135 sur 528) visent des comptes qui n'existent pas : signature d'attaques par dictionnaire de noms, sans connaissance préalable du serveur. Le reste vise surtout des comptes génériques présents sur tout système Unix.

## 5. Bonus — détecteur statistique (IsolationForest)

Chaque IP (27 au total) est décrite par 9 caractéristiques (échecs, échecs sur comptes invalides, comptes distincts, durée, débit d'échecs par minute, part de root, DNS suspects, scans, succès), passées en log(1+x). La forêt d'isolement (300 arbres, contamination « auto », graine fixe) signale les IP atypiques sans seuil manuel.

| Comparaison des IP signalées | Nombre | Adresses |
|:---|---:|:---|
| Règles ET IsolationForest | 7 | 103.99.0.122, 112.95.230.3, 123.235.32.19, 183.62.140.253, 185.190.58.151, 187.141.143.180, 5.188.10.180 |
| Règles seulement | 4 | 106.5.5.195, 119.4.203.64, 5.36.59.76, 60.2.12.12 |
| IsolationForest seulement | 2 | 119.137.62.142, 173.234.31.186 |

| Sévérité | Règle | IP | Évén. | Début | Fin | Description |
|:---|:---|:---|---:|:---|:---|:---|
| HIGH | ISOLATION\_FOREST | `103.99.0.122` | 46 | 10/12/2024 09:11:20 | 10/12/2024 11:04:45 | Comportement atypique (score 0.60) : 46 échecs, 19 comptes, 0.4 échecs/min, 0 succès |
| HIGH | ISOLATION\_FOREST | `187.141.143.180` | 80 | 10/12/2024 09:12:46 | 10/12/2024 09:20:02 | Comportement atypique (score 0.66) : 80 échecs, 28 comptes, 11.0 échecs/min, 0 succès |
| MEDIUM | ISOLATION\_FOREST | `173.234.31.186` | 2 | 10/12/2024 06:55:46 | 10/12/2024 07:08:30 | Comportement atypique (score 0.50) : 2 échecs, 1 comptes, 0.2 échecs/min, 0 succès |
| MEDIUM | ISOLATION\_FOREST | `112.95.230.3` | 26 | 10/12/2024 07:27:52 | 10/12/2024 07:28:51 | Comportement atypique (score 0.52) : 26 échecs, 3 comptes, 26.0 échecs/min, 0 succès |
| MEDIUM | ISOLATION\_FOREST | `123.235.32.19` | 7 | 10/12/2024 07:32:27 | 10/12/2024 07:34:33 | Comportement atypique (score 0.51) : 7 échecs, 1 comptes, 3.3 échecs/min, 0 succès |
| MEDIUM | ISOLATION\_FOREST | `5.188.10.180` | 18 | 10/12/2024 08:24:32 | 10/12/2024 08:26:40 | Comportement atypique (score 0.53) : 18 échecs, 7 comptes, 8.4 échecs/min, 0 succès |
| MEDIUM | ISOLATION\_FOREST | `185.190.58.151` | 17 | 10/12/2024 09:07:23 | 10/12/2024 09:13:22 | Comportement atypique (score 0.51) : 17 échecs, 4 comptes, 2.8 échecs/min, 0 succès |
| MEDIUM | ISOLATION\_FOREST | `119.137.62.142` | 1 | 10/12/2024 09:32:20 | 10/12/2024 09:32:20 | Comportement atypique (score 0.56) : 0 échecs, 1 comptes, 0.0 échecs/min, 1 succès |
| MEDIUM | ISOLATION\_FOREST | `183.62.140.253` | 286 | 10/12/2024 10:54:27 | 10/12/2024 11:04:43 | Comportement atypique (score 0.59) : 286 échecs, 10 comptes, 27.9 échecs/min, 0 succès |

Lecture : les règles sont explicables et reproductibles (« 5 échecs en 10 min ») ; le modèle repère des profils inhabituels sans seuil, y compris légitimes (une IP qui ne fait qu'une connexion réussie est rare donc « atypique »). Il complète les règles pour orienter l'investigation mais ne les remplace pas.

## Recommandations de remédiation

- **1. Authentification par clé uniquement. **Dans `/etc/ssh/sshd_config` : `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PubkeyAuthentication yes` (MFA en plus pour les comptes d'administration). Justification : les 528 échecs observés sont tous des devinettes de mot de passe, issues de 23 IP ; 1 connexion(s) réussie(s) sur 1 reposaient sur un simple mot de passe — un seul mot de passe faible deviné suffit donc à compromettre le serveur. Avec des clés, ces attaques deviennent inopérantes quel que soit leur volume.
- **2. Interdire la connexion directe de root et restreindre les comptes. **`PermitRootLogin no` et `AllowUsers`/`AllowGroups` (liste blanche des comptes autorisés). Justification : 71,6 % des échecs ciblent root, seul compte présent sur toutes les machines et qui donne un contrôle total ; 25,6 % des échecs visent des comptes inexistants (4 IP ont balayé au moins 5 noms). Une liste blanche rejette ces essais d'emblée, et passer par un compte nominatif puis sudo assure la traçabilité.
- **3. Blocage automatique des adresses répétées. **fail2ban (prison sshd : maxretry = 5, findtime = 10m, bantime ≥ 1h, prison « recidive » pour les récidivistes) complété par `MaxAuthTries 3`. Justification : les 10 IP les plus actives produisent 94,3 % des échecs ; avec les seuils de cet outil, 11 IP auraient été bannies et environ 443 échecs (83,9 %) évités. Prévoir une liste blanche (ignoreip) pour les sorties NAT de l'entreprise afin d'éviter de bloquer des utilisateurs légitimes.

**Mesures complémentaires. **10 connexions sans identification SSH (scans) et 85 sources au DNS inverse incohérent montrent que le service est activement sondé : ne pas l'exposer directement à Internet (VPN ou bastion, filtrage par pare-feu), et surveiller en continu (mode --follow de cet outil ou envoi vers un SIEM).

## Limites

Analyse a posteriori fondée sur des seuils fixes : une IP partagée (NAT, proxy d'entreprise) peut produire des faux positifs ; une attaque distribuée ou très lente peut rester sous les seuils (faux négatifs). La discussion complète figure dans la note d'analyse critique (docs/note\_analyse\_critique.md).
