"""Chemins des fichiers locaux du projet."""

from pathlib import Path

# On part de l'emplacement de config.py, quel que soit le dossier du terminal.
RACINE = Path(__file__).resolve().parent
DONNEES = RACINE / "donnees"
SOURCE = DONNEES  # On peut changer le dossier de lecture pour les tests.
SORTIE = DONNEES / "vulnerabilites.csv"

MODE = "local"
ENVOI = False


def preparer_dossiers():
    """Créer les dossiers de travail manquants au démarrage de main.py."""
    for nom in ("avis", "alertes", "mitre", "first"):
        dossier = SOURCE / nom
        dossier.mkdir(parents=True, exist_ok=True)
    SORTIE.parent.mkdir(parents=True, exist_ok=True)


# Plus tard, on ajoutera les réglages du mode web.
# Les seuils attendront l'analyse d'Emma et la messagerie le module de Raphaël.
