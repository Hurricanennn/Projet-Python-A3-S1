"""Réglages communs à la collecte des CVE, à l'export et aux notifications."""

import os
from pathlib import Path

# On part de l'emplacement de config.py, quel que soit le dossier du terminal.
RACINE = Path(__file__).resolve().parent
DONNEES = RACINE / "donnees"
SOURCE = DONNEES  # On peut changer le dossier de lecture pour les tests.
SORTIE = DONNEES / "vulnerabilites.csv"

# En mode "local", on lit les fichiers JSON. En mode "web", on utilise ces URL.
MODE = "local"
AVIS = "https://www.cert.ssi.gouv.fr/avis/feed/"
ALERTES = "https://www.cert.ssi.gouv.fr/alerte/feed/"
# charger_fiche() remplace {cve} par l'identifiant de la vulnérabilité.
MITRE = "https://cveawg.mitre.org/api/cve/{cve}"
FIRST = "https://api.first.org/data/v1/epss?cve={cve}"

DELAI = 2  # Secondes de pause avant chaque requête.
TIMEOUT = 10  # Secondes d'attente pour la connexion ou la lecture.

# Pour un score CVSS 3.1 entre 7 inclus et 9 exclu, on vérifie aussi l'EPSS.
# À partir de 9, la gravité suffit à retenir la vulnérabilité.
SEUIL_CVSS_ELEVE = 7.0
SEUIL_CVSS_CRITIQUE = 9.0
SEUIL_EPSS = 0.50  # Valeur provisoire à revoir après l'analyse du notebook.

# Un dictionnaire par produit suivi. L'exemple du guide est laissé en commentaire.
ABONNEMENTS = [
    # {
    #     "editeur": "Delta",
    #     "produit": "Atlas",
    #     "version": "2.1",
    #     "destinataire": os.getenv("DESTINATAIRE_ATLAS"),
    # },
]
ENVOI = False  # Afficher un aperçu des messages sans envoyer de mail.


def preparer_dossiers():
    """Créer les dossiers de travail manquants au démarrage de main.py."""
    for nom in ("avis", "alertes", "mitre", "first"):
        dossier = SOURCE / nom
        dossier.mkdir(parents=True, exist_ok=True)
    SORTIE.parent.mkdir(parents=True, exist_ok=True)


def parametres_smtp():
    """Lire les réglages de messagerie uniquement avant un envoi réel."""
    hote = os.getenv("SMTP_HOTE")
    expediteur = os.getenv("SMTP_EXPEDITEUR")
    mot_de_passe = os.getenv("SMTP_MOT_DE_PASSE")
    if not hote or not expediteur or not mot_de_passe:
        raise ValueError(
            "Renseigner SMTP_HOTE, SMTP_EXPEDITEUR et SMTP_MOT_DE_PASSE "
            "dans les variables d'environnement avant l'envoi."
        )

    # os.getenv renvoie du texte. Le serveur SMTP attend un numéro de port entier.
    try:
        port = int(os.getenv("SMTP_PORT", "587"))
    except ValueError as erreur:
        raise ValueError("SMTP_PORT doit être un nombre entier.") from erreur
    if not 1 <= port <= 65535:
        raise ValueError("SMTP_PORT doit être compris entre 1 et 65535.")

    return {
        "hote": hote,
        "port": port,
        "expediteur": expediteur,
        "mot_de_passe": mot_de_passe,
    }
