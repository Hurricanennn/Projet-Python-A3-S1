"""Lecture des bulletins et des fiches de vulnérabilité, sur disque ou en ligne."""

import json
import re
import time
from pathlib import Path

import config


def _verifier_document(document, source):
    """Les autres modules ont besoin d'un dictionnaire pour accéder aux clés."""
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
    """Renvoie les chemins triés des fichiers JSON, avec ou sans extension."""
    chemins = []
    for chemin in sorted(Path(dossier).iterdir()):
        if chemin.name.startswith(".") or not chemin.is_file():
            continue
        # Les archives du professeur peuvent utiliser l'identifiant seul.
        if chemin.suffix.lower() in ("", ".json"):
            chemins.append(chemin)
    return chemins


def telecharger(url):
    """Renvoie la réponse HTTP vérifiée. Le lecteur choisit .content ou .json()."""
    # La lecture locale ne nécessite pas l'installation de requests.
    import requests

    time.sleep(config.DELAI)
    reponse = requests.get(url, timeout=config.TIMEOUT)
    reponse.raise_for_status()
    return reponse


def charger_fiche(source, cve):
    """Charge une fiche brute de MITRE ou de FIRST selon le mode de config.py."""
    adresses = {"mitre": config.MITRE, "first": config.FIRST}
    if source not in adresses:
        raise ValueError(f"Source inconnue : {source}. Choisir 'mitre' ou 'first'.")

    if not isinstance(cve, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
        raise ValueError(f"Identifiant CVE invalide : {cve}")

    if config.MODE == "local":
        dossier = config.SOURCE / source
        for nom in (cve + ".json", cve):
            chemin = dossier / nom
            if chemin.is_file():
                return lire_json(chemin)
        raise FileNotFoundError(f"Fiche {cve} introuvable dans {dossier}")

    if config.MODE == "web":
        if cve.startswith("CVE-0000-"):
            raise ValueError("Les CVE fictives du guide sont réservées au mode local.")
        url = adresses[source].format(cve=cve)
        reponse = telecharger(url)
        try:
            document = reponse.json()
        except ValueError as erreur:
            raise ValueError(f"Réponse JSON invalide pour {url}") from erreur
        return _verifier_document(document, url)

    raise ValueError(f"Mode inconnu : {config.MODE}. Choisir 'local' ou 'web'.")
