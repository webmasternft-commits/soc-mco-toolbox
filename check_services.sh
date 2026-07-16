#!/bin/bash
#
# check_services.sh — Vérification de services (production petite infra / PME)
# Vérifie qu'un service web répond (code HTTP + temps de réponse + certificat TLS)
# et qu'une base MySQL/MariaDB répond. Code de sortie 0 (OK) / 1 (problème) :
# à brancher sur un job cron, un wrapper d'alerte, ou une sonde externe.
#
# Usage :
#   ./check_services.sh
#   ./check_services.sh -u https://www.exemple.fr/ -w nginx -s mariadb
#   ./check_services.sh -u http://localhost/sante -e 204 -t 2
#
#   -u  URL à tester                    -e  code HTTP attendu (défaut 200)
#   -t  temps de réponse max en s (défaut : pas de limite)
#   -x  alerte si le certificat TLS expire dans moins de N jours (défaut 15, 0 = désactivé)
#   -w  service web systemd (-w '' : ne pas vérifier le service, garder le test HTTP)
#   -s  service BDD systemd (-s '' : désactiver tout le volet base de données)
#   -U  utilisateur BDD                 -P  mot de passe BDD
#   -p  port BDD pour le test TCP de repli (défaut 3306)

set -uo pipefail

URL="http://localhost/"
EXPECTED_CODE="200"
MAX_TIME=""
CERT_MIN_DAYS=15
WEB_SVC="apache2"
DB_SVC="mysql"
DB_USER="monitor"
DB_PASS=""
DB_PORT="3306"

while getopts "u:e:t:x:w:s:U:P:p:" opt; do
  case $opt in
    u) URL="$OPTARG" ;;
    e) EXPECTED_CODE="$OPTARG" ;;
    t) MAX_TIME="$OPTARG" ;;
    x) CERT_MIN_DAYS="$OPTARG" ;;
    w) WEB_SVC="$OPTARG" ;;
    s) DB_SVC="$OPTARG" ;;
    U) DB_USER="$OPTARG" ;;
    P) DB_PASS="$OPTARG" ;;
    p) DB_PORT="$OPTARG" ;;
    *) echo "Usage: $0 [-u url] [-e code_http] [-t tps_max_s] [-x jours_cert] [-w svc_web] [-s svc_bdd] [-U user_bdd] [-P mdp_bdd] [-p port_bdd]"; exit 1 ;;
  esac
done

STATUS=0
ok()  { echo "✅ $1"; }
ko()  { echo "❌ $1"; STATUS=1; }

# Vérifie l'état d'un service via systemctl (ignoré proprement si systemd est absent :
# conteneur, WSL… — le test applicatif curl/mysqladmin fait alors foi).
check_systemd() {
    local svc="$1"
    if [ -z "$svc" ]; then
        echo "ℹ️  vérification du service systemd désactivée ('')"
    elif ! command -v systemctl >/dev/null 2>&1; then
        echo "ℹ️  systemctl non disponible, état du service $svc non vérifié"
    elif systemctl is-active --quiet "$svc" 2>/dev/null; then
        ok "$svc actif (systemctl)"
    else
        ko "$svc inactif ou non installé"
    fi
}

echo "== Service web${WEB_SVC:+ : $WEB_SVC} =="
check_systemd "$WEB_SVC"

if command -v curl >/dev/null 2>&1; then
    # Anti-flapping : un échec ponctuel (GC, pic de charge, perte d'un paquet) ne doit
    # pas déclencher d'alerte — on retente une fois après 3 s avant de déclarer KO.
    # Le timeout curl reste toujours au-dessus du seuil -t demandé, sinon un -t 10
    # serait inatteignable (curl abandonnerait avant).
    CURL_MAX=$(awk -v t="${MAX_TIME:-0}" 'BEGIN { print (t+0 > 4) ? t+2 : 5 }')
    tester_http() { curl -s -o /dev/null -w "%{http_code} %{time_total}" --max-time "$CURL_MAX" "$URL" 2>/dev/null || echo "000 -"; }
    RES=$(tester_http)
    CODE=${RES%% *}
    if [ "$CODE" != "$EXPECTED_CODE" ]; then
        sleep 3
        RES=$(tester_http)
        CODE=${RES%% *}
    fi
    TIME=${RES##* }

    if [ "$CODE" = "$EXPECTED_CODE" ]; then
        ok "HTTP $CODE en ${TIME}s sur $URL"
        # Temps de réponse : un service qui répond en 8 s est en panne du point de vue
        # de l'utilisateur, même s'il renvoie 200.
        if [ -n "$MAX_TIME" ] && ! awk -v t="$TIME" -v max="$MAX_TIME" 'BEGIN { exit !(t <= max) }'; then
            ko "temps de réponse ${TIME}s > seuil ${MAX_TIME}s sur $URL"
        fi
    elif [ "$CODE" = "000" ]; then
        ko "aucune réponse HTTP sur $URL (service injoignable ou timeout > ${CURL_MAX}s, confirmé après 2 essais)"
    else
        ko "HTTP $CODE sur $URL (attendu $EXPECTED_CODE, confirmé après 2 essais)"
    fi
else
    echo "ℹ️  curl non disponible, test HTTP ignoré"
fi

# --- Certificat TLS (si URL en https) ---
# Un certificat expiré = site inaccessible pour tous les navigateurs : autant le voir venir.
case "$URL" in
  https://*)
    if [ "$CERT_MIN_DAYS" -gt 0 ] 2>/dev/null && command -v openssl >/dev/null 2>&1; then
        CERT_HOST=$(printf '%s' "$URL" | sed -E 's|https://([^/:]+).*|\1|')
        # Respecte un éventuel port non standard dans l'URL (https://host:8443/...)
        CERT_PORT=$(printf '%s' "$URL" | sed -nE 's|^https://[^/:]+:([0-9]+).*|\1|p')
        FIN_CERT=$(echo | openssl s_client -servername "$CERT_HOST" -connect "$CERT_HOST:${CERT_PORT:-443}" 2>/dev/null \
                   | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
        if [ -n "$FIN_CERT" ]; then
            FIN_EPOCH=$(date -d "$FIN_CERT" +%s 2>/dev/null || echo "")
            if [ -n "$FIN_EPOCH" ]; then
                JOURS=$(( (FIN_EPOCH - $(date +%s)) / 86400 ))
                if [ "$JOURS" -lt "$CERT_MIN_DAYS" ]; then
                    ko "certificat TLS de $CERT_HOST expire dans $JOURS jour(s) — renouveler !"
                else
                    ok "certificat TLS de $CERT_HOST valide encore $JOURS jour(s)"
                fi
            fi
        else
            ko "impossible de lire le certificat TLS de $CERT_HOST"
        fi
    fi
    ;;
esac

echo
if [ -z "$DB_SVC" ]; then
    echo "== Base de données : volet désactivé (-s '') =="
else
echo "== Base de données : $DB_SVC =="
check_systemd "$DB_SVC"

if command -v mysqladmin >/dev/null 2>&1; then
    # Mot de passe passé via MYSQL_PWD : jamais d'option -p seule (qui ouvrirait un
    # prompt interactif et bloquerait le script sous cron), ni de mot de passe
    # visible dans la liste des processus (ps).
    if MYSQL_PWD="$DB_PASS" mysqladmin ping -u "$DB_USER" --connect-timeout=5 --silent 2>/dev/null; then
        ok "mysqladmin ping : mysqld is alive"
    else
        ko "mysqladmin ping a échoué (vérifier identifiants / service)"
    fi
elif command -v timeout >/dev/null 2>&1; then
    # Repli sans client MySQL : simple test d'ouverture du port (via /dev/tcp de bash).
    if timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$DB_PORT" 2>/dev/null; then
        ok "port $DB_PORT ouvert (test TCP basique — installer mysqladmin pour un vrai ping)"
    else
        ko "mysqladmin absent ET port $DB_PORT injoignable sur 127.0.0.1"
    fi
else
    echo "ℹ️  mysqladmin et timeout non disponibles, test BDD ignoré"
fi
fi   # fin du volet base de données

echo
if [ "$STATUS" -eq 0 ]; then
    echo "Résultat global : OK"
else
    echo "Résultat global : PROBLÈME DÉTECTÉ"
fi
exit $STATUS
