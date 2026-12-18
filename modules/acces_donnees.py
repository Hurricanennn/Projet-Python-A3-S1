"""Lecture des bulletins et des fiches de vulnérabilité, sur disque."""

import json
import re
from pathlib import Path

import config


def _verifier_document(document, source):
    if not isinstance(document, dict):
        raise ValueError(f"{source} : un dictionnaire JSON était attendu.")
    return document


def lire_json(chemin):
    if chemin is None:
        raise ValueError("Il manque le chemin du fichier JSON.")

    chemin = Path(chemin)
    try:
        with chemin.open("r", encoding="utf-8-sig") as fichier:
            document = json.load(fichier)
    except json.JSONDecodeError as erreur:
        raise json.JSONDecodeError(
            f"{chemin} : {erreur.msg}", erreur.doc, erreur.pos
        ) from erreur

    return _verifier_document(document, chemin)


def lister_fichiers(dossier):
    chemins = []
    for chemin in sorted(Path(dossier).iterdir()):
        if chemin.name.startswith(".") or not chemin.is_file():
            continue
        # Les archives du professeur peuvent utiliser l'identifiant seul.
        if chemin.suffix.lower() in ("", ".json"):
            chemins.append(chemin)
    return chemins


def charger_fiche(source, cve):
    """Lire la fiche locale de MITRE ou de FIRST pour une CVE."""
    if source not in ("mitre", "first"):
        raise ValueError(f"Source inconnue : {source}. Choisir 'mitre' ou 'first'.")

    if not isinstance(cve, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
        raise ValueError(f"Identifiant CVE invalide : {cve}")

    dossier = config.SOURCE / source
    for nom in (cve + ".json", cve):
        chemin = dossier / nom
        if chemin.is_file():
            return lire_json(chemin)
    raise FileNotFoundError(f"Fiche {cve} introuvable dans {dossier}")


# On ajoutera telecharger() quand on passera à la collecte en ligne.
