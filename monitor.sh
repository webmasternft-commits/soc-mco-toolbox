#!/bin/bash
#
# monitor.sh — Supervision légère MCO (production petite infra / PME)
# CPU (/proc/stat) / RAM / TOUS les disques / charge / disponibilité,
# seuils d'alerte, anti-spam, alertes mail et/ou webhook, rotation des logs.
#
# Usage :
#   ./monitor.sh [-l log] [-a alert_log] [-c seuil_cpu] [-r seuil_ram] [-d seuil_disk]
#                [-m mail] [-W webhook_url] [-C cooldown_min]
#
#   -m  destinataire mail (nécessite un MTA configuré : postfix, msmtp…)
#   -W  URL de webhook — JSON {"text": "..."} compatible Slack / Mattermost / Rocket.Chat
#   -C  anti-spam : max 1 alerte du même type toutes les n minutes (recommandé : 30)
#
# Crontab (exécution toutes les 5 min) :
#   */5 * * * * /usr/local/bin/monitor.sh -C 30 -m admin@pme.local >> /var/log/mco_cron.log 2>&1

set -uo pipefail

LOG="/var/log/mco_monitor.log"
ALERT_LOG="/var/log/mco_alerts.log"
SEUIL_CPU=90
SEUIL_RAM=90
SEUIL_DISK=95
MAIL_TO=""
WEBHOOK=""
COOLDOWN_MIN=0
MAX_LOG_KB=5120   # rotation simple des logs au-delà de ~5 Mo (évite de remplir /var/log)

while getopts "l:a:c:r:d:m:W:C:" opt; do
  case $opt in
    l) LOG="$OPTARG" ;;
    a) ALERT_LOG="$OPTARG" ;;
    c) SEUIL_CPU="$OPTARG" ;;
    r) SEUIL_RAM="$OPTARG" ;;
    d) SEUIL_DISK="$OPTARG" ;;
    m) MAIL_TO="$OPTARG" ;;
    W) WEBHOOK="$OPTARG" ;;
    C) COOLDOWN_MIN="$OPTARG" ;;
    *) echo "Usage: $0 [-l log] [-a alert_log] [-c seuil_cpu] [-r seuil_ram] [-d seuil_disk] [-m mail] [-W webhook] [-C cooldown_min]"; exit 1 ;;
  esac
done

for v in "$SEUIL_CPU" "$SEUIL_RAM" "$SEUIL_DISK" "$COOLDOWN_MIN"; do
    case "$v" in ''|*[!0-9]*) echo "Erreur : seuils et cooldown doivent être des entiers (reçu : '$v')."; exit 1 ;; esac
done

# Si on n'a pas les droits d'écrire dans /var/log, on retombe sur le dossier courant
touch "$LOG" 2>/dev/null || LOG="./mco_monitor.log"
touch "$ALERT_LOG" 2>/dev/null || ALERT_LOG="./mco_alerts.log"

# --- Rotation simple des logs ---
rotation() {
    local f="$1"
    if [ -f "$f" ] && [ "$(du -k "$f" 2>/dev/null | cut -f1)" -ge "$MAX_LOG_KB" ] 2>/dev/null; then
        mv -f "$f" "$f.1"
    fi
}
rotation "$LOG"
rotation "$ALERT_LOG"

DATE=$(date '+%Y-%m-%d %H:%M:%S')
HOST=$(hostname 2>/dev/null || echo "?")

# Remplace par "NA" toute valeur qui n'est pas un entier (parsing raté, locale exotique…)
valider_entier() {
    case "${1:-}" in
        ''|*[!0-9]*) echo "NA" ;;
        *) echo "$1" ;;
    esac
}

# --- CPU (% utilisé) ---
# Méthode principale : /proc/stat échantillonné sur 1 s (fiable, indépendant de la locale
# et disponible même dans un conteneur minimal). Repli : parsing de top (LC_ALL=C car la
# sortie de top change selon la langue du système).
if [ -r /proc/stat ]; then
    read -r _ u1 n1 s1 i1 w1 x1 y1 z1 _ < /proc/stat
    sleep 1
    read -r _ u2 n2 s2 i2 w2 x2 y2 z2 _ < /proc/stat
    T1=$((u1+n1+s1+i1+w1+x1+y1+z1)); T2=$((u2+n2+s2+i2+w2+x2+y2+z2))
    if [ $((T2 - T1)) -gt 0 ]; then
        CPU=$(( ( (T2-T1) - ((i2+w2)-(i1+w1)) ) * 100 / (T2-T1) ))
    else
        CPU="NA"
    fi
elif command -v top >/dev/null 2>&1; then
    CPU=$(LC_ALL=C top -bn1 | grep -i "Cpu(s)" | sed 's/.*, *\([0-9.]*\)%* id.*/\1/' | awk '{printf "%.0f", 100-$1}')
else
    CPU="NA"
fi
CPU=$(valider_entier "$CPU")

# --- RAM (% utilisée) ---
if command -v free >/dev/null 2>&1; then
    RAM=$(free | awk '/Mem:/ {printf "%.0f", $3/$2*100}')
else
    RAM="NA"
fi
RAM=$(valider_entier "$RAM")

# --- Disques : TOUS les systèmes de fichiers réels (pas seulement /) ---
# Sortie : lignes "pourcentage point_de_montage". Un serveur avec /var ou /home plein
# est en panne même si / va bien. Les volumes pleins PAR CONCEPTION sont exclus :
# /dev/loopN (snaps Ubuntu : squashfs en lecture seule, toujours à 100 %) et /dev/srN
# (lecteurs optiques) — sinon, alerte permanente injustifiée.
DISKS=$(df -P 2>/dev/null | awk 'NR > 1 && $1 ~ /^\/dev\// && $1 !~ /^\/dev\/(loop|sr[0-9])/ {gsub("%","",$5); print $5, $6}' | sort -rn)
if [ -z "$DISKS" ]; then
    # Repli (conteneurs, environnements exotiques) : au moins la racine
    DISKS=$(df -P / 2>/dev/null | awk 'NR==2 {for (i=NF; i>0; i--) if ($i ~ /^[0-9]+%$/) { sub(/%/, "", $i); print $i, $NF; break }}')
fi
DISK_MAX=$(printf '%s\n' "$DISKS" | awk 'NR==1 {print $1}')
DISK_MAX=$(valider_entier "$DISK_MAX")

# --- Charge moyenne (1/5/15 min) ---
LOAD=$(awk '{print $1"/"$2"/"$3}' /proc/loadavg 2>/dev/null || echo "NA")

# --- Disponibilité générale ---
if command -v uptime >/dev/null 2>&1; then
    UPTIME=$(uptime -p 2>/dev/null || uptime)
else
    UPTIME="uptime indisponible"
fi

LINE="$DATE | $HOST | CPU:${CPU}% | RAM:${RAM}% | DISK_MAX:${DISK_MAX}% | LOAD:${LOAD} | ${UPTIME}"
echo "$LINE" >> "$LOG"
echo "$LINE"

# --- Alertes ---
# Anti-spam optionnel (-C n) : sous cron toutes les 5 min, un disque plein génèrerait
# sinon 288 alertes/jour. L'horodatage de la dernière alerte de chaque type est mémorisé
# dans un petit fichier d'état à côté du log d'alertes.
STATE_FILE="${ALERT_LOG}.state"

notifier() {
    local msg="$1"
    if [ -n "$MAIL_TO" ]; then
        if command -v mail >/dev/null 2>&1; then
            echo "$msg" | mail -s "[MCO] Alerte serveur $HOST" "$MAIL_TO"
        else
            echo "$DATE | ALERTE : envoi mail impossible (commande 'mail' absente)" >> "$ALERT_LOG"
        fi
    fi
    if [ -n "$WEBHOOK" ]; then
        if command -v curl >/dev/null 2>&1; then
            curl -s -m 10 -H 'Content-Type: application/json' \
                 -d "{\"text\": \"[MCO] $HOST : $msg\"}" "$WEBHOOK" >/dev/null 2>&1 \
                || echo "$DATE | ALERTE : envoi webhook impossible" >> "$ALERT_LOG"
        else
            echo "$DATE | ALERTE : envoi webhook impossible (curl absent)" >> "$ALERT_LOG"
        fi
    fi
}

alert() {
    local type="$1" msg="$2"
    local now last
    now=$(date +%s)
    if [ "$COOLDOWN_MIN" -gt 0 ] && [ -f "$STATE_FILE" ]; then
        last=$(awk -v t="$type" '$1 == t {print $2}' "$STATE_FILE" 2>/dev/null | tail -1)
        if [ -n "$last" ] && [ $((now - last)) -lt $((COOLDOWN_MIN * 60)) ]; then
            return 0   # alerte du même type déjà émise il y a moins de COOLDOWN_MIN minutes
        fi
    fi
    { [ -f "$STATE_FILE" ] && grep -v "^$type " "$STATE_FILE"; echo "$type $now"; } \
        > "$STATE_FILE.tmp" 2>/dev/null && mv "$STATE_FILE.tmp" "$STATE_FILE"

    echo "$DATE | ALERTE : $msg" >> "$ALERT_LOG"
    echo "🚨 $msg"
    notifier "$msg"
}

[ "$CPU" != "NA" ] && [ "$CPU" -ge "$SEUIL_CPU" ] && alert CPU "CPU à ${CPU}% (seuil ${SEUIL_CPU}%)"
[ "$RAM" != "NA" ] && [ "$RAM" -ge "$SEUIL_RAM" ] && alert RAM "RAM à ${RAM}% (seuil ${SEUIL_RAM}%)"

# Une alerte par point de montage au-dessus du seuil
while read -r pct mnt; do
    [ -z "${mnt:-}" ] && continue
    case "$pct" in ''|*[!0-9]*) continue ;; esac
    [ "$pct" -ge "$SEUIL_DISK" ] && alert "DISK:$mnt" "Disque $mnt à ${pct}% (seuil ${SEUIL_DISK}%)"
done <<< "$DISKS"

exit 0
