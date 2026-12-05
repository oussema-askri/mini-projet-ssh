# Note d'analyse critique

*Mini-projet « Détection d'attaques par force brute dans des logs SSH » — analyse de `SSH_2k.log` (Loghub, 2 000 lignes, 10 déc. 06:55 → 11:04).*

## 1. Choix des seuils

Les valeurs par défaut reprennent celles de **fail2ban** (`maxretry = 5`, `findtime = 10 min`), référence
connue des équipes d'exploitation : **N = 5 échecs, T = 10 min, K = 5 noms distincts**.

Une analyse de sensibilité sur le jeu de données (23 IP en échec, 528 échecs) montre que ces seuils sont
dans une zone stable :

| N \ T | 1 min | 5 min | 10 min | 60 min |
|---|---|---|---|---|
| 3 | 13 IP — 96 % des échecs | 13 IP — 96 % | 13 IP — 96 % | 13 IP — 96 % |
| **5** | 11 IP — 95 % | 11 IP — 95 % | **11 IP — 95 %** | 11 IP — 95 % |
| 10 | 5 IP — 86 % | 6 IP — 90 % | 6 IP — 90 % | 6 IP — 90 % |
| 20 | 3 IP — 68 % | 4 IP — 83 % | 4 IP — 83 % | 4 IP — 83 % |

Les attaques réelles sont des **rafales très denses** (jusqu'à 28 échecs/min pour `183.62.140.253`,
26 échecs en 59 s pour `112.95.230.3`) : T a donc peu d'influence entre 5 et 60 min, alors que N
au-delà de 10 fait perdre des attaquants. Abaisser N à 3 n'apporte que 2 IP et 1 % des échecs, au prix
d'un risque accru de faux positifs (un humain qui se trompe trois fois). Pour K, les valeurs 3 / 5 / 10 / 20
donnent 9 / 4 / 3 / 1 alertes : K = 5 isole les balayages par dictionnaire (19 et 28 noms) sans signaler
un administrateur qui essaie deux ou trois comptes. Le seuil de la règle de compromission réutilise N :
une connexion après 1 ou 2 échecs est un comportement humain normal.

Les niveaux de sévérité (HIGH à partir de 4·N échecs, etc.) sont une **convention** destinée au tri par
l'analyste ; ils ne mesurent pas un risque réel.

## 2. Faux positifs possibles

* **Passerelle NAT / proxy d'entreprise.** Des dizaines d'utilisateurs légitimes partagent une IP publique.
  Un lundi matin après une expiration de mots de passe, 5 échecs en 10 min depuis cette IP suffisent à une
  alerte force brute ; pire, le **détecteur de compromission** lèverait une alerte CRITICAL lorsqu'un
  collègue se connecte ensuite avec succès depuis la même IP, alors que les échecs venaient d'autres
  personnes. Sur une longue période, la même IP accumule aussi des noms d'utilisateurs distincts
  (énumération signalée à tort, la règle portant sur toute la période).
* **Automatisation mal configurée** : script de sauvegarde, supervision ou Ansible utilisant un mot de
  passe expiré, qui réessaie en boucle (un seul compte, cadence régulière).
* **Détecteur statistique** : IsolationForest signale `119.137.62.142`, la seule connexion réussie
  (`fztu`), parce qu'une IP sans aucun échec est *rare* dans ce jeu dominé par les attaques. « Atypique »
  n'est pas « malveillant » : le modèle oriente l'enquête mais ne peut pas décider seul.

## 3. Faux négatifs possibles

Le jeu de données en contient deux exemples concrets que les règles ne signalent pas :

* **Attaque lente (« low and slow »)** : `52.80.34.196` fait 5 essais (`test9`, `test`, `matlab`…)
  espacés d'environ **48 minutes** (07:07, 07:56, 08:44, 09:32, 10:21). Jamais plus d'un échec par
  fenêtre de 10 min, et seulement 3 noms distincts : aucune alerte.
* **Attaque distribuée** : `103.207.39.165`, `.212` et `.16` (même /24) exécutent **la même séquence**
  `support → uucp → admin` à des heures différentes. Chaque adresse reste sous le seuil ; c'est une seule
  campagne. Un botnet de milliers d'IP (*password spraying*) passe de même totalement inaperçu.
* **Compromission depuis une autre adresse** : l'attaquant trouve le mot de passe depuis l'IP A et se
  connecte depuis l'IP B, ou attend plus de T minutes avant de se connecter. La règle (même IP, fenêtre
  précédente) le manque.
* **Messages non couverts** : variantes d'autres versions d'OpenSSH (`Connection closed by authenticating
  user …`, `maximum authentication attempts exceeded`), journaux `journald`, ou ligne
  `Disconnecting: Too many authentication failures for root` qui ne contient pas l'IP.
* **Journaux altérés** : après une compromission, l'attaquant peut effacer ses traces. L'empreinte SHA-256
  prouve que le fichier n'a pas changé *depuis son acquisition*, pas qu'il est complet.

## 4. Limites de l'outil

* Analyse **a posteriori** d'un fichier ; le mode `--follow` est un suivi simple (un fichier, scrutation
  périodique), sans persistance de l'état entre deux exécutions.
* **Date incomplète** : l'année est supposée (paramètre) et le fuseau horaire est inconnu (heure locale du
  serveur) ; la corrélation avec d'autres sources demande de fixer ces deux hypothèses.
* Les expressions régulières sont liées au format de messages d'OpenSSH ; un changement de version ou de
  configuration (`LogLevel`) peut faire chuter le taux de reconnaissance (à surveiller via les compteurs).
* En mode batch, les événements *reconnus* sont gardés en mémoire pour être partagés entre détecteurs
  (environ 240 000 événements pour 650 000 lignes : acceptable, mais pas pour des milliards de lignes).
* L'échantillon couvre 4 heures : la répartition horaire n'y est pas représentative, d'où la validation
  nécessaire sur la version complète du jeu de données.

## 5. Pistes d'amélioration

1. **Corréler au-delà de l'IP** : par compte ciblé (toutes IP confondues), par sous-réseau /24 ou par
   ASN, et par *séquence* de noms essayés — ce qui détecterait la campagne `103.207.39.0/24`.
2. **Fenêtres multiples** : un seuil court (5 en 10 min) et un seuil long (par ex. 10 en 24 h) pour les
   attaques lentes comme `52.80.34.196`.
3. **Compromission par compte** : alerter sur toute connexion réussie à un compte massivement visé dans
   les heures précédentes, quelle que soit l'IP, et vérifier l'IP habituelle de l'utilisateur.
4. **Liste blanche** (sorties NAT connues, bastions) dans un fichier de configuration, pour supprimer les
   faux positifs décrits plus haut.
5. **Reconstitution des sessions** via le PID `sshd[…]` pour relier `Invalid user`, `Failed none`,
   `Failed password` et `Too many authentication failures` (qui n'a pas d'IP).
6. **Enrichissement et réponse** : géolocalisation hors ligne (GeoLite2), listes de réputation, export
   vers un SIEM (JSON lines), génération de règles fail2ban/nftables soumises à validation humaine.
