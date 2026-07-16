#!/bin/bash
#
# detect_bruteforce.sh — TVC B1-M11
# Détecte les tentatives de bruteforce dans un fichier de log.
#
# Supporte 2 formats automatiquement :
#   1) Format "TP SOC"   : [09:00:05] login failed - user: admin - IP: 212.45.88.12
#                          (avec ou sans marqueurs user:/IP: — log multi-sources inclus)
#   2) Format Linux réel : lignes contenant "Failed password ... from <IP>" (auth.log / journalctl)
#
# Usage :
#   ./detect_bruteforce.sh <fichier_log|-> [seuil]
#
#   Accepte aussi les logs compressés (.gz, archivés par logrotate) et l'entrée
#   standard avec "-" :
#     ./detect_bruteforce.sh /var/log/auth.log.2.gz 5
#     journalctl -u ssh --since today | ./detect_bruteforce.sh - 5
#
# Codes de sortie (exploitables dans un script d'alerte ou un cron) :
#   0 = analyse effectuée, aucune alerte
#   1 = analyse effectuée, au moins une alerte (bruteforce ou compromission probable)
#   2 = erreur d'utilisation (fichier absent, seuil invalide)

set -euo pipefail

LOGFILE="${1:-}"
SEUIL="${2:-10}"

if [ -z "$LOGFILE" ] || { [ "$LOGFILE" != "-" ] && [ ! -f "$LOGFILE" ]; }; then
    echo "Usage : $0 <fichier_log|-> [seuil_alerte]"
    echo "  seuil_alerte : nombre d'échecs à partir duquel une IP/un compte est signalé (défaut : 10)"
    exit 2
fi

case "$SEUIL" in
    ''|*[!0-9]*) echo "Erreur : le seuil doit être un entier positif (reçu : '$SEUIL')."; exit 2 ;;
esac

# Le script parcourt le log plusieurs fois : stdin et .gz sont d'abord matérialisés
# dans un fichier temporaire (supprimé en sortie).
TMPFILE=""
trap '[ -n "$TMPFILE" ] && rm -f "$TMPFILE"' EXIT
if [ "$LOGFILE" = "-" ]; then
    TMPFILE=$(mktemp)
    cat > "$TMPFILE"
    LOGFILE="$TMPFILE"
elif [[ "$LOGFILE" == *.gz ]]; then
    TMPFILE=$(mktemp)
    if ! gzip -dc "$LOGFILE" > "$TMPFILE" 2>/dev/null; then
        echo "Erreur : impossible de décompresser '$LOGFILE'."
        exit 2
    fi
    LOGFILE="$TMPFILE"
fi

echo "=================================================================="
echo " detect_bruteforce.sh — analyse de $LOGFILE (seuil = $SEUIL échecs)"
echo "=================================================================="

# --- Détection du format ---
if grep -q "login failed" "$LOGFILE" 2>/dev/null; then
    FORMAT="tp"
elif grep -qE "Failed password|authentication failure" "$LOGFILE" 2>/dev/null; then
    FORMAT="syslog"
else
    echo "⚠️  Aucun échec de connexion reconnu dans ce fichier (formats supportés : TP SOC, auth.log Linux)."
    exit 0
fi

echo "Format détecté : $FORMAT"
echo

NB_ALERTES_IP=0
NB_ALERTES_COMPTE=0
NB_COMPROMISSIONS=0

# Affiche "count valeur" avec une alerte au-dessus du seuil (utilisé pour IP et comptes)
afficher_avec_seuil() {
    local libelle="$1"
    while read -r count valeur; do
        [ -z "${valeur:-}" ] && continue
        if [ "$count" -ge "$SEUIL" ]; then
            echo "⚠️  ALERTE bruteforce : $valeur ($count échecs)${libelle:+ $libelle}"
        else
            echo "   $valeur : $count échec(s)"
        fi
    done
}

# Compte les entrées "count valeur" qui atteignent le seuil
compter_alertes() {
    awk -v s="$SEUIL" 'NF >= 2 && $1 >= s' | wc -l
}

if [ "$FORMAT" = "tp" ]; then
    TOTAL=$(grep -c "login failed" "$LOGFILE")
    echo "🔢 Total des échecs de connexion : $TOTAL"
    echo

    # Extrait "IP compte" de chaque ligne, dans les 2 variantes du format TP :
    #   "login failed - user: admin - IP: 212.45.88.12"   (marqueurs user:/IP:)
    #   "[VPN] 01:12 login failed admin 145.77.22.19"     (log multi-sources, sans marqueurs)
    extraire_ip_compte() {
        awk '{
            ip = ""; compte = ""
            for (i = 1; i <= NF; i++) {
                if ($i == "IP:")   ip = $(i+1)
                if ($i == "user:") compte = $(i+1)
            }
            if (ip == "")
                for (i = 2; i <= NF; i++)
                    if ($i ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}$/) { ip = $i; if (compte == "") compte = $(i-1) }
            if (ip != "") print ip, (compte == "" ? "?" : compte)
        }'
    }

    IP_COUNTS=$({ grep "login failed" "$LOGFILE" || true; } | extraire_ip_compte \
        | awk '{print $1}' | sort | uniq -c | sort -rn)
    COMPTE_COUNTS=$({ grep "login failed" "$LOGFILE" || true; } | extraire_ip_compte \
        | awk '{print $2}' | sort | uniq -c | sort -rn)

    echo "== Échecs par IP =="
    printf '%s\n' "$IP_COUNTS" | afficher_avec_seuil ""
    NB_ALERTES_IP=$(printf '%s\n' "$IP_COUNTS" | compter_alertes)

    echo
    echo "== Échecs par compte ciblé =="
    printf '%s\n' "$COMPTE_COUNTS" | afficher_avec_seuil "(compte)"
    NB_ALERTES_COMPTE=$(printf '%s\n' "$COMPTE_COUNTS" | compter_alertes)

    echo
    echo "== Connexion réussie après une rafale d'échecs (compromission probable) =="
    # Lecture chronologique : on ne compte que les échecs SURVENUS AVANT chaque succès.
    COMPROM=$(awk -v seuil="$SEUIL" '
        {
            ip = ""
            for (i = 1; i <= NF; i++) {
                if ($i == "IP:") ip = $(i+1)
                else if ($i ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}$/ && ip == "") ip = $i
            }
        }
        /login failed/  && ip != "" { fails[ip]++; next }
        /login success/ && ip != "" && fails[ip] >= seuil {
            printf "🚨 %s   (précédé de %d échecs sur la même IP)\n", $0, fails[ip]
        }
    ' "$LOGFILE")

elif [ "$FORMAT" = "syslog" ]; then
    TOTAL=$(grep -c "Failed password" "$LOGFILE" || true)
    echo "🔢 Total des échecs de connexion : $TOTAL"
    echo

    # L'IP est le champ qui suit le mot "from" (plus fiable qu'une position fixe).
    IP_COUNTS=$({ grep "Failed password" "$LOGFILE" || true; } \
        | awk '{for(i=1;i<NF;i++) if ($i=="from") {print $(i+1); break}}' \
        | sort | uniq -c | sort -rn)
    # Gère aussi "Failed password for invalid user <compte>" (compte inexistant).
    COMPTE_COUNTS=$({ grep "Failed password" "$LOGFILE" || true; } \
        | awk '{for(i=1;i<NF;i++) if ($i=="for") {
                    u = $(i+1)
                    if (u=="invalid" && $(i+2)=="user") u = $(i+3) " (compte inexistant)"
                    print u; break
                }}' \
        | sort | uniq -c | sort -rn)

    echo "== Top IP en échec d'authentification (auth.log) =="
    printf '%s\n' "$IP_COUNTS" | afficher_avec_seuil ""
    NB_ALERTES_IP=$(printf '%s\n' "$IP_COUNTS" | compter_alertes)

    echo
    echo "== Comptes ciblés =="
    printf '%s\n' "$COMPTE_COUNTS" | afficher_avec_seuil "(compte)"
    NB_ALERTES_COMPTE=$(printf '%s\n' "$COMPTE_COUNTS" | compter_alertes)

    echo
    echo "== Connexion réussie après une rafale d'échecs (compromission probable) =="
    COMPROM=$(awk -v seuil="$SEUIL" '
        /Failed password/ {
            for (i=1; i<NF; i++) if ($i=="from") { fails[$(i+1)]++; break }
            next
        }
        /Accepted (password|publickey)/ {
            for (i=1; i<NF; i++) if ($i=="from") {
                if (fails[$(i+1)] >= seuil)
                    printf "🚨 %s   (précédé de %d échecs sur la même IP)\n", $0, fails[$(i+1)]
                break
            }
        }
    ' "$LOGFILE")
fi

if [ -n "$COMPROM" ]; then
    printf '%s\n' "$COMPROM"
    NB_COMPROMISSIONS=$(printf '%s\n' "$COMPROM" | grep -c "🚨" || true)
else
    echo "   (aucune compromission de ce type détectée)"
fi

TOTAL_ALERTES=$((NB_ALERTES_IP + NB_ALERTES_COMPTE + NB_COMPROMISSIONS))
echo
echo "=================================================================="
echo " Synthèse : $NB_ALERTES_IP IP en alerte | $NB_ALERTES_COMPTE compte(s) en alerte | $NB_COMPROMISSIONS compromission(s) probable(s)"
if [ "$TOTAL_ALERTES" -gt 0 ]; then
    echo " Fin d'analyse — ALERTE (code retour 1)."
    echo "=================================================================="
    exit 1
fi
echo " Fin d'analyse — rien à signaler (code retour 0)."
echo "=================================================================="
