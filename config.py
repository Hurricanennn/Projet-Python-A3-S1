# Réglages communs à tout le projet.
# Choisir entre les données locales et les services en ligne.
# Définir les chemins des dossiers, les URL des flux et des API, puis le délai entre les requêtes.
# Regrouper les paramètres des alertes comme les produits suivis et les seuils de gravité.
# Lire les identifiants de messagerie depuis l'environnement. Aucun secret ne doit figurer ici.

from pathlib import Path

RACINE = Path(__file__).resolve().parent
SOURCE = RACINE / "donnees"
MODE = "local"  # Choisir "web" pour interroger MITRE et FIRST.

AVIS = "https://www.cert.ssi.gouv.fr/avis/feed/"
ALERTES = "https://www.cert.ssi.gouv.fr/alerte/feed/"
MITRE = "https://cveawg.mitre.org/api/cve/{cve}"
FIRST = "https://api.first.org/data/v1/epss?cve={cve}"

DELAI = 2  # Secondes de pause avant chaque requête.
TIMEOUT = 10  # Secondes d'attente pour la connexion ou la lecture.
