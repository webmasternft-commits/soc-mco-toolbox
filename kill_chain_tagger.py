#!/usr/bin/env python3
"""
kill_chain_tagger.py — TVC B1-M11

Etiquette chaque ligne suspecte d'un fichier de log avec la phase d'attaque
probable (version simplifiee, inspiree de la Cyber Kill Chain / MITRE ATT&CK).

Usage :
    python3 kill_chain_tagger.py <fichier_log>
    python3 kill_chain_tagger.py <fichier_log> --csv sortie.csv
    python3 kill_chain_tagger.py <fichier_log> --all       # affiche aussi les lignes non taguees
    python3 kill_chain_tagger.py <fichier_log> --timeline  # ordre chronologique du log
                                                           # (au lieu du tri par phase)

Accepte les fichiers texte, les .gz (archives logrotate) et "-" pour lire stdin :
    journalctl --since yesterday | python3 kill_chain_tagger.py - --timeline
"""

import sys
import csv
import gzip
import argparse

# Ordre important : la 1ere correspondance trouvee dans la ligne est utilisee.
# La numerotation 1-8 suit l'ordre chronologique typique d'une attaque,
# ce qui permet de trier l'affichage dans l'ordre de la kill chain.
PHASES = [
    ("login failed",            "1 - Reconnaissance / Bruteforce"),
    ("failed password",         "1 - Reconnaissance / Bruteforce"),
    ("login success",           "2 - Acces initial"),
    ("accepted password",       "2 - Acces initial"),
    ("access granted",          "2 - Acces initial (ressource)"),
    ("privilege escalation",    "3 - Elevation de privileges"),
    ("account enumeration",     "3 - Decouverte (Discovery)"),
    ("new user created",        "4 - Persistance (compte)"),
    ("group membership change", "4 - Persistance (groupe admin)"),
    ("added to administrators", "4 - Persistance (groupe admin)"),
    ("scheduled task created",  "4 - Persistance (tache planifiee)"),
    ("powershell execution",    "5 - Execution / outillage"),
    ("download file",           "5 - Execution / outillage"),
    ("suspicious process",      "5 - Execution / outillage"),
    ("access file-srv",         "6 - Mouvement lateral"),
    ("download detected",       "7 - Exfiltration"),
    ("outbound connection",     "7 - Exfiltration / C2"),
    ("log deletion",            "8 - Anti-forensics"),
    ("security logs cleared",   "8 - Anti-forensics"),
    ("vpn disconnect",          "8 - Anti-forensics / repli"),
]

NB_PHASES_MAJEURES = 8

# Couleur ANSI par phase majeure (du froid vers le rouge au fil de l'attaque) —
# appliquee uniquement si la sortie est un terminal (pas dans un fichier ou un pipe).
COULEURS = {
    "1": "\033[36m",  # cyan
    "2": "\033[32m",  # vert
    "3": "\033[33m",  # jaune
    "4": "\033[35m",  # magenta
    "5": "\033[34m",  # bleu
    "6": "\033[95m",  # magenta clair
    "7": "\033[91m",  # rouge clair
    "8": "\033[31m",  # rouge
}
RESET = "\033[0m"


def colorer(phase: str, use_color: bool) -> str:
    """Retourne le libelle de phase, colore si la sortie est un terminal."""
    if not use_color or phase == "-":
        return f"{phase:36s}"
    return f"{COULEURS.get(phase[0], '')}{phase:36s}{RESET}"


def tag_line(line: str):
    low = line.lower()
    for keyword, phase in PHASES:
        if keyword in low:
            return phase
    return None


def ouvrir_log(path: str):
    """Ouvre un log : fichier texte, .gz (archives logrotate) ou '-' pour stdin."""
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="ignore")
    return open(path, encoding="utf-8", errors="ignore")


def main():
    parser = argparse.ArgumentParser(description="Etiquette les lignes de log par phase d'attaque")
    parser.add_argument("logfile", help="fichier de log a analyser")
    parser.add_argument("--csv", help="exporter le resultat dans un fichier CSV", default=None)
    parser.add_argument("--all", action="store_true", help="afficher aussi les lignes non taguees")
    parser.add_argument("--timeline", action="store_true",
                        help="afficher dans l'ordre chronologique du log (defaut : tri par phase)")
    parser.add_argument("--no-color", action="store_true", help="desactiver les couleurs")
    args = parser.parse_args()

    rows = []  # (num_ligne, phase, ligne)
    f = None
    try:
        f = ouvrir_log(args.logfile)
        for num, line in enumerate(f, start=1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            phase = tag_line(line)
            if phase:
                rows.append((num, phase, line))
            elif args.all:
                rows.append((num, "-", line))
    except (OSError, gzip.BadGzipFile) as e:
        print(f"Erreur : impossible de lire '{args.logfile}' ({e}).", file=sys.stderr)
        sys.exit(1)
    finally:
        if f is not None and f is not sys.stdin:
            f.close()

    if not rows:
        print("Aucune ligne suspecte reconnue dans ce fichier.")
        return

    use_color = sys.stdout.isatty() and not args.no_color

    if args.timeline:
        # Ordre chronologique du log : utile pour "rejouer" l'attaque telle qu'elle s'est deroulee.
        rows_sorted = rows
    else:
        # Tri par phase (ordre chronologique de la kill chain), puis ordre d'apparition.
        # Le prefixe numerique "1 - " ... "8 - " rend le tri alphabetique correct.
        rows_sorted = sorted(rows, key=lambda r: (r[1], r[0]))

    print(f"{'LIGNE':>5s} | {'PHASE':36s} | CONTENU")
    print("-" * 100)
    for num, phase, line in rows_sorted:
        print(f"{num:5d} | {colorer(phase, use_color)} | {line}")

    phases_used = sorted({p for _, p, _ in rows if p != "-"})
    majeures = sorted({p.split(" - ")[0] for p in phases_used})
    print()
    print(f"Phases distinctes detectees : {len(phases_used)}")
    for p in phases_used:
        print(f"  - {p}")
    print(f"\nPhases majeures de la kill chain couvertes : {len(majeures)} / {NB_PHASES_MAJEURES}"
          f"  ({', '.join(majeures)})")

    if args.csv:
        try:
            with open(args.csv, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["num_ligne", "phase", "ligne"])
                for num, phase, line in rows:  # ordre chronologique du log
                    writer.writerow([num, phase, line])
        except OSError as e:
            print(f"Erreur : impossible d'ecrire '{args.csv}' ({e.strerror}).", file=sys.stderr)
            sys.exit(1)
        print(f"\nExport CSV : {args.csv}")


if __name__ == "__main__":
    main()
