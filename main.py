# Point d'entrée du projet. Ce fichier organisera les étapes dans l'ordre.
#
# 1. Lire les avis et les alertes du CERT-FR, puis retrouver les CVE de chaque bulletin.
# 2. Interroger MITRE et FIRST une seule fois par CVE, même si plusieurs bulletins la citent.
# 3. Regrouper les résultats dans un tableau et l'enregistrer dans donnees/vulnerabilites.csv.
# 4. Sélectionner les alertes qui concernent chaque abonné et préparer les notifications.
#
# Pour explorer le CSV sans relancer la collecte, on ouvrira analyse.ipynb séparément.
