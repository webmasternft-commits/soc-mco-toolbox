# Scripts d'exploitation — détection SOC, supervision MCO, sauvegarde 3-2-1

Boîte à outils autonome (bash / python3 standard, aucune dépendance à installer) pour
administrer une petite infrastructure Linux : détection d'intrusion dans les logs,
supervision avec alertes, et sauvegardes vérifiées selon la règle 3-2-1.

**Installation type sur un serveur :**

```bash
sudo cp *.sh /usr/local/bin/ && sudo chmod +x /usr/local/bin/*.sh
sudo cp kill_chain_tagger.py /usr/local/bin/ && sudo chmod +x /usr/local/bin/kill_chain_tagger.py
```

## 1. Détection / investigation

### `detect_bruteforce.sh`

Détecte un bruteforce dans un log d'authentification : échecs par IP et par compte
(alerte au-dessus du seuil), et connexions réussies **après** une rafale d'échecs
(compromission probable — seuls les échecs antérieurs au succès sont comptés).

Formats reconnus automatiquement : `auth.log` Linux réel (`Failed password for X from Y`,
y compris `invalid user`, compromission détectée sur `Accepted password/publickey`) et
format applicatif simple (`login failed - user: X - IP: Y`, avec ou sans marqueurs).

```bash
detect_bruteforce.sh /var/log/auth.log 10               # analyse directe
detect_bruteforce.sh /var/log/auth.log.2.gz 10          # archive logrotate
journalctl -u ssh --since today | detect_bruteforce.sh - 10   # via journalctl
```

Codes de sortie : `0` = rien à signaler, `1` = au moins une alerte, `2` = erreur d'usage.
Exemple d'usage en cron d'alerte quotidien :

```bash
0 7 * * * detect_bruteforce.sh /var/log/auth.log 10 > /tmp/bf.txt || mail -s "[SOC] Bruteforce détecté" admin@pme.local < /tmp/bf.txt
```

### `kill_chain_tagger.py`

Outil de triage forensique : étiquette chaque ligne suspecte d'un log avec sa phase
d'attaque probable, numérotée dans l'ordre d'une attaque type (1 bruteforce → 2 accès →
3 élévation/découverte → 4 persistance → 5 exécution → 6 mouvement latéral →
7 exfiltration → 8 anti-forensics), avec numéro de ligne, phases colorées dans un
terminal, et synthèse des phases couvertes (X / 8).

```bash
kill_chain_tagger.py /var/log/auth.log
kill_chain_tagger.py incident.log --timeline            # rejouer l'attaque dans l'ordre réel
kill_chain_tagger.py incident.log --csv rapport.csv     # export pour rapport d'incident
journalctl --since yesterday | kill_chain_tagger.py - --timeline
```

Accepte fichiers texte, `.gz` et stdin (`-`). `--all` affiche aussi les lignes non
taguées, `--no-color` désactive les couleurs.

⚠️ L'outil tague **toutes** les lignes correspondant à un mot-clé, y compris l'activité
légitime (connexions normales en « Accès initial ») : le tri entre bruit et attaque
reste le travail de l'analyste.

## 2. Supervision MCO

### `monitor.sh`

Supervision légère sans agent : CPU (mesure `/proc/stat` sur 1 s, repli `top`), RAM,
**tous les systèmes de fichiers** (un `/var` plein est une panne même si `/` va bien),
charge moyenne, uptime. Journalise chaque passage, alerte au-dessus des seuils par mail
et/ou webhook, avec anti-spam et rotation automatique de ses propres logs (~5 Mo).

```bash
monitor.sh                                              # seuils par défaut : 90/90/95
monitor.sh -c 80 -r 80 -d 90 -m admin@pme.local -C 30   # mail, max 1 alerte/type/30 min
monitor.sh -W https://hooks.slack.com/services/XXX -C 30  # webhook Slack/Mattermost

# Crontab recommandé :
*/5 * * * * /usr/local/bin/monitor.sh -C 30 -m admin@pme.local >> /var/log/mco_cron.log 2>&1
```

Options : `-l` log métriques, `-a` log alertes, `-c/-r/-d` seuils CPU/RAM/disque (%),
`-m` mail (nécessite un MTA : postfix, msmtp…), `-W` URL webhook (JSON `{"text": …}`),
`-C` cooldown anti-spam en minutes. Sans `-C`, un disque plein = 288 alertes/jour.

### `check_services.sh`

Sonde applicative : service web (code HTTP attendu, temps de réponse, **expiration du
certificat TLS**) et base MySQL/MariaDB (`mysqladmin ping`, ou test TCP du port en repli).
Anti-flapping : tout échec HTTP est confirmé par un second essai à 3 s d'intervalle.
Code de sortie 0/1 → se branche sur cron, un wrapper d'alerte ou une sonde externe.

```bash
check_services.sh -u https://www.exemple.fr/ -w nginx -s mariadb -U monitor -P 'mdp'
check_services.sh -u http://localhost/sante -e 204 -t 2       # healthcheck : 204 en < 2 s
check_services.sh -u https://www.exemple.fr/ -x 30            # alerte si cert < 30 jours

# Crontab avec alerte mail :
*/10 * * * * check_services.sh -u https://www.exemple.fr/ -t 3 > /tmp/chk.txt || mail -s "[MCO] Service KO" admin@pme.local < /tmp/chk.txt
```

Options : `-u` URL, `-e` code HTTP attendu (défaut 200), `-t` temps de réponse max en s,
`-x` seuil d'alerte certificat en jours (défaut 15, 0 = désactivé), `-w/-s` services
systemd (`-w ''` saute la vérification du service web, `-s ''` désactive tout le volet
BDD — utile sur une machine sans base), `-U/-P` identifiants BDD (mot de passe transmis
via `MYSQL_PWD`, jamais visible dans `ps` ni bloquant sous cron), `-p` port BDD pour le
test TCP de repli. Les URL `https://host:8443/` (port non standard) sont gérées pour le
test de certificat.

## 3. Sauvegarde 3-2-1

### `backup_3-2-1.sh`

Sauvegarde base + fichiers selon la règle 3-2-1 (3 copies, 2 supports, 1 hors site) :

- dump MySQL/MariaDB cohérent (`--single-transaction --routines --events --triggers`),
  compressé, **vérifié** (`gzip -t`), avec empreinte SHA-256 et chiffrement GPG optionnel ;
- snapshots de fichiers **incrémentaux** (`rsync --link-dest`) : chaque snapshot est
  complet et restaurable seul, mais les fichiers inchangés ne consomment aucun espace ;
- copie hors site rsync/SSH (avec `-H` pour préserver les hard links) ;
- rétention locale automatique, verrou anti-chevauchement (`flock`),
  mail en cas d'échec, code de sortie 0/1 ;
- en cas d'échec du dump, le fichier partiel est supprimé — jamais de fausse sauvegarde.

```bash
backup_3-2-1.sh -d ecommerce -w /var/www/html -b /backups -r user@srv-backup:/backups -k 7 -m admin@pme.local
backup_3-2-1.sh -d ecommerce -b /backups -g backup@pme.local   # dump chiffré GPG

# Crontab quotidien à 2h30 :
30 2 * * * /usr/local/bin/backup_3-2-1.sh -d ecommerce -w /var/www/html -b /backups -r user@srv-backup:/backups -m admin@pme.local
```

**Authentification MySQL** : créer un utilisateur dédié et mettre son mot de passe dans
`~/.my.cnf` (`chmod 600`), jamais sur la ligne de commande :

```ini
[client]
user=backup
password=********
```

```sql
CREATE USER 'backup'@'localhost' IDENTIFIED BY '********';
GRANT SELECT, LOCK TABLES, SHOW VIEW, EVENT, TRIGGER, PROCESS ON *.* TO 'backup'@'localhost';
```

⚠️ **Une sauvegarde n'est prouvée que par un test de restauration.** Planifier
régulièrement : `gunzip < dump.sql.gz | mysql base_de_test` et une restauration
de fichiers depuis un snapshot.

## Logs d'exemple (`sample_logs/`)

`auth_soc.log` (mono-source) et `multi_source.log` (VPN/AD/endpoint/fichiers/système)
permettent de tester `detect_bruteforce.sh` et `kill_chain_tagger.py` immédiatement.

## Positionnement : ces scripts vs outils dédiés

Ces scripts couvrent une petite infra (serveur unique, PME) sans budget outillage, et
servent au dépannage/investigation sur machine isolée. Sur une infra plus large ou
critique, les compléter ou les remplacer par les outils spécialisés :

- **fail2ban** : bannissement automatique temps réel des IP en bruteforce ;
- **SIEM** (Wazuh, Splunk, Sentinel…) : corrélation multi-sources et détection temps réel ;
- **supervision** (Zabbix, Prometheus + Alertmanager, Uptime Kuma…) : métriques fines,
  historisation, tableaux de bord ;
- **sauvegarde** (BorgBackup, restic…) : déduplication, chiffrement natif, dépôts distants.

Les scripts restent utiles à côté de ces outils : ils n'ont aucune dépendance et
fonctionnent partout, immédiatement.

## Licence

[MIT](LICENSE) — utilisation, modification et redistribution libres.
