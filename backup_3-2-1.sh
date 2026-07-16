#!/bin/bash
#
# backup_3-2-1.sh — Sauvegarde 3-2-1 (production petite infra / PME)
# Sauvegarde une base MySQL/MariaDB + un dossier de fichiers, avec :
#   - dump vérifié (gzip -t) + empreinte SHA-256, chiffrement GPG optionnel
#   - snapshots incrémentaux rsync --link-dest (chaque snapshot est complet,
#     mais les fichiers inchangés ne coûtent aucun espace disque supplémentaire)
#   - rétention locale, copie hors site, verrou anti-chevauchement
#   - notification mail en cas d'échec, code de sortie exploitable sous cron
#
# Usage :
#   ./backup_3-2-1.sh -d ecommerce -w /var/www/html -b /backups [-r user@srv:/backups] [-k 7]
#
#   -d  base à sauvegarder (mysqldump)      -w  dossier de fichiers à sauvegarder
#   -b  dossier de sauvegarde local          -r  destination rsync hors site (optionnel)
#   -k  jours de rétention locale (défaut 7) -u  utilisateur MySQL (défaut backup)
#   -g  destinataire GPG : chiffre le dump (le .sql.gz en clair est supprimé)
#   -m  mail à prévenir en cas d'échec (nécessite un MTA configuré)
#
# Authentification MySQL : créer un utilisateur dédié en lecture seule et mettre son
# mot de passe dans ~/.my.cnf (chmod 600) — jamais sur la ligne de commande :
#   [client]
#   user=backup
#   password=********
#
# Crontab (tous les jours à 2h30) :
#   30 2 * * * /usr/local/bin/backup_3-2-1.sh -d ecommerce -w /var/www/html -b /backups -r user@srv:/backups -m admin@pme.local
#
# Code de sortie : 0 si tout est OK, 1 si au moins une étape a échoué.
# ⚠️  Une sauvegarde n'est prouvée que par un test de restauration : planifier
#     régulièrement un `gunzip < dump.sql.gz | mysql base_de_test`.

set -uo pipefail

DB=""
WEBDIR=""
BACKUP_DIR="/backups"
REMOTE=""
KEEP_DAYS=7
DB_USER="backup"
GPG_TO=""
MAIL_TO=""

while getopts "d:w:b:r:k:u:g:m:" opt; do
  case $opt in
    d) DB="$OPTARG" ;;
    w) WEBDIR="$OPTARG" ;;
    b) BACKUP_DIR="$OPTARG" ;;
    r) REMOTE="$OPTARG" ;;
    k) KEEP_DAYS="$OPTARG" ;;
    u) DB_USER="$OPTARG" ;;
    g) GPG_TO="$OPTARG" ;;
    m) MAIL_TO="$OPTARG" ;;
    *) echo "Usage: $0 -d <base> -w <dossier_web> -b <dossier_backup> [-r user@host:/chemin] [-k jours] [-u user_bdd] [-g dest_gpg] [-m mail_echec]"; exit 1 ;;
  esac
done

case "$KEEP_DAYS" in
    ''|*[!0-9]*) echo "Erreur : -k doit être un nombre de jours entier (reçu : '$KEEP_DAYS')."; exit 1 ;;
esac

if [ -z "$DB" ] && [ -z "$WEBDIR" ]; then
    echo "Erreur : rien à sauvegarder — indiquer au moins une base (-d) ou un dossier (-w)."
    exit 1
fi

DATE=$(date +%F_%Hh%M)
if ! mkdir -p "$BACKUP_DIR" 2>/dev/null || [ ! -w "$BACKUP_DIR" ]; then
    echo "Erreur : impossible de créer ou d'écrire dans '$BACKUP_DIR'."
    exit 1
fi
# Chemin absolu : requis par rsync --link-dest, et évite toute ambiguïté sous cron
BACKUP_DIR=$(cd "$BACKUP_DIR" && pwd)

LOG="$BACKUP_DIR/backup.log"
STATUS=0
log() { echo "$(date '+%F %T') | $1" | tee -a "$LOG"; }

# --- Verrou anti-chevauchement ---
# Sous cron, si une sauvegarde dure plus longtemps que l'intervalle entre deux
# exécutions, deux copies simultanées se marcheraient dessus (rsync hors site surtout).
if command -v flock >/dev/null 2>&1; then
    exec 9>"$BACKUP_DIR/.backup.lock"
    if ! flock -n 9; then
        echo "$(date '+%F %T') | SKIP - une sauvegarde est déjà en cours (verrou), abandon."
        exit 0
    fi
fi

log "=== Début de sauvegarde ($DATE) ==="

# --- 1. Sauvegarde de la base de données ---
if [ -n "$DB" ]; then
    if command -v mysqldump >/dev/null 2>&1; then
        DUMP_FILE="$BACKUP_DIR/${DB}_${DATE}.sql.gz"
        # --single-transaction : dump cohérent sans verrouiller les tables (InnoDB)
        # --routines --events --triggers : sans eux, procédures stockées, événements
        # planifiés et triggers sont PERDUS à la restauration.
        # pipefail (défini en tête de script) garantit qu'un échec de mysqldump est
        # bien détecté même si gzip, lui, se termine sans erreur.
        if mysqldump --single-transaction --quick --routines --events --triggers \
                     -u "$DB_USER" "$DB" 2>>"$LOG" | gzip > "$DUMP_FILE" \
           && gzip -t "$DUMP_FILE" 2>>"$LOG"; then
            # gzip -t : vérifie l'intégrité de l'archive — une sauvegarde non vérifiée
            # n'est pas une sauvegarde.
            if [ -n "$GPG_TO" ]; then
                if command -v gpg >/dev/null 2>&1 \
                   && gpg --batch --yes --encrypt -r "$GPG_TO" -o "$DUMP_FILE.gpg" "$DUMP_FILE" 2>>"$LOG"; then
                    rm -f "$DUMP_FILE"
                    DUMP_FILE="$DUMP_FILE.gpg"
                else
                    log "ERREUR - chiffrement GPG vers '$GPG_TO' impossible (dump en clair conservé)"
                    STATUS=1
                fi
            fi
            if command -v sha256sum >/dev/null 2>&1; then
                (cd "$BACKUP_DIR" && sha256sum "$(basename "$DUMP_FILE")" > "$DUMP_FILE.sha256")
            fi
            log "OK  - Base '$DB' sauvegardée et vérifiée -> $DUMP_FILE ($(du -h "$DUMP_FILE" 2>/dev/null | cut -f1))"
        else
            rm -f "$DUMP_FILE" "$DUMP_FILE.sha256"   # ne pas laisser traîner un dump partiel/vide
            log "ERREUR - échec ou corruption du mysqldump sur '$DB' (dump partiel supprimé)"
            STATUS=1
        fi
    else
        log "ERREUR - mysqldump non disponible alors qu'une base est demandée (-d)"
        STATUS=1
    fi
fi

# --- 2. Sauvegarde des fichiers (snapshots incrémentaux) ---
if [ -n "$WEBDIR" ]; then
    if [ ! -d "$WEBDIR" ]; then
        log "ERREUR - le dossier '$WEBDIR' n'existe pas"
        STATUS=1
    elif command -v rsync >/dev/null 2>&1; then
        DEST="$BACKUP_DIR/www_$DATE"
        # --link-dest : les fichiers identiques au snapshot précédent sont des liens
        # physiques (hard links) — chaque snapshot est complet et restaurable seul,
        # mais seuls les fichiers modifiés consomment de l'espace.
        PREV=$(find "$BACKUP_DIR" -maxdepth 1 -type d -name "www_*" 2>/dev/null | sort | tail -1)
        mkdir -p "$DEST"
        if rsync -a --delete ${PREV:+--link-dest="$PREV"} "$WEBDIR"/ "$DEST"/ 2>>"$LOG"; then
            log "OK  - Snapshot de '$WEBDIR' -> $DEST${PREV:+ (incrémental depuis $(basename "$PREV"))}"
        else
            # Même principe que pour le dump : jamais de snapshot partiel qui passerait
            # pour une sauvegarde valide (et servirait de --link-dest au passage suivant).
            rm -rf "$DEST"
            log "ERREUR - échec rsync sur '$WEBDIR' (snapshot partiel supprimé)"
            STATUS=1
        fi
    else
        log "ERREUR - rsync non disponible alors qu'un dossier est demandé (-w)"
        STATUS=1
    fi
fi

# --- 3. Copie hors site (règle 3-2-1) ---
if [ -n "$REMOTE" ]; then
    if command -v rsync >/dev/null 2>&1; then
        # -H : préserve les hard links des snapshots (sinon la copie distante explose en taille)
        if rsync -azH "$BACKUP_DIR"/ "$REMOTE"/ 2>>"$LOG"; then
            log "OK  - Copie hors site vers $REMOTE"
        else
            log "ERREUR - échec de la copie hors site vers $REMOTE"
            STATUS=1
        fi
    else
        log "ERREUR - rsync non disponible : copie hors site impossible"
        STATUS=1
    fi
else
    log "INFO - pas de destination hors site indiquée (-r) : la règle 3-2-1 n'est pas complète"
fi

# --- 4. Rétention locale (dumps, empreintes et snapshots www_*) ---
DELETED_SQL=$(find "$BACKUP_DIR" -maxdepth 1 \( -name "*.sql.gz" -o -name "*.sql.gz.gpg" -o -name "*.sha256" \) \
              -mtime "+$KEEP_DAYS" -print -delete | wc -l)
# Les snapshots sont sélectionnés par la date de leur NOM, pas par mtime : rsync -a
# recopie l'horodatage du dossier source sur le snapshot — un site jamais modifié
# donnerait des snapshots "anciens" dès leur création, supprimés aussitôt par -mtime.
DELETED_WWW=0
if CUTOFF="www_$(date -d "$KEEP_DAYS days ago" +%F_%Hh%M 2>/dev/null)" && [ "$CUTOFF" != "www_" ]; then
    for OLD_DIR in "$BACKUP_DIR"/www_*; do
        [ -d "$OLD_DIR" ] || continue
        [ "$OLD_DIR" = "${DEST:-}" ] && continue          # jamais le snapshot du jour
        [[ "$(basename "$OLD_DIR")" < "$CUTOFF" ]] || continue
        rm -rf "$OLD_DIR" && DELETED_WWW=$((DELETED_WWW + 1))
    done
else
    log "INFO - rétention des snapshots ignorée (date -d indisponible sur ce système)"
fi
log "INFO - rétention : $DELETED_SQL fichier(s) SQL et $DELETED_WWW snapshot(s) www supprimés (> $KEEP_DAYS jours)"

# --- 5. Bilan + notification d'échec ---
if [ "$STATUS" -eq 0 ]; then
    log "=== Fin de sauvegarde : OK ==="
else
    log "=== Fin de sauvegarde : AU MOINS UNE ERREUR (voir ci-dessus) ==="
    if [ -n "$MAIL_TO" ] && command -v mail >/dev/null 2>&1; then
        tail -30 "$LOG" | mail -s "[BACKUP] ÉCHEC sauvegarde sur $(hostname 2>/dev/null || echo '?')" "$MAIL_TO"
    fi
fi
exit "$STATUS"
