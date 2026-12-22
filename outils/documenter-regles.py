#!/usr/bin/env python3
"""Écrit docs/REGLES.md à partir des fichiers de règles.   outils/documenter-regles.py

À relancer après avoir ajouté ou modifié une règle. Nécessite PyYAML.
"""
import pathlib
import yaml

RACINE = pathlib.Path(__file__).resolve().parent.parent
FAMILLES = [
    ("connexions", "Connexions"), ("comptes", "Comptes"), ("droits", "Droits d'administrateur"),
    ("programmes", "Programmes"), ("protection", "Protection de la machine"), ("systeme", "Réglages et matériel"),
    ("scenarios", "Scénarios d'attaque"), ("nexlog", "Nexlog lui-même"),
]


def niveau(score):
    return "urgent" if score >= 70 else "question" if score >= 40 else "information"


lignes = []
total = 0
for dossier, nom in FAMILLES:
    regles = [yaml.safe_load(f.read_text(encoding="utf-8")) for f in sorted((RACINE / "regles" / dossier).glob("*.yml"))]
    regles = [r for r in regles if r["id"] != "NX-NEX-99"]
    total += len(regles)
    lignes += [f"\n## {nom}\n", "| Règle | Ce qu'elle repère | Départ | MITRE ATT&CK | ISO 27001 |", "|---|---|---|---|---|"]
    for r in regles:
        n = r["nexlog"]
        mitre = ", ".join(t.removeprefix("attack.").upper() for t in r.get("tags", []) if t.startswith("attack.t"))
        lignes.append(
            f"| {r['id']} | **{r['title']}.** {r['description']} | {n['score']} ({niveau(n['score'])}) | {mitre or '–'} | {', '.join(n.get('iso27001', [])) or '–'} |"
        )

tete = f"""# Les {total} règles livrées

Page écrite par `outils/documenter-regles.py` à partir du dossier `regles/`. Ne pas la modifier à la main.

« Départ » est la gravité de base, sur 100. Le contexte l'augmente ou la diminue ensuite :
voir [DETECTION.md](DETECTION.md). Sous 40, l'alerte reste une information ; de 40 à 69, Nexlog
pose une question ; à partir de 70, il prévient tout de suite."""
(RACINE / "docs").mkdir(exist_ok=True)
(RACINE / "docs/REGLES.md").write_text(tete + "\n" + "\n".join(lignes) + "\n", encoding="utf-8")
print(f"docs/REGLES.md : {total} règles")
