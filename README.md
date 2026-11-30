Network Analyse

Scanner réseau et boîte à outils de diagnostic pour Windows, avec une interface simple et un thème clair ou sombre.

Network Analyse détecte les appareils de ton réseau local (adresse IP, nom, adresse MAC, constructeur) et regroupe les outils de diagnostic dont on a besoin au quotidien : ping, traceroute, diagnostic de connexion et speed test.

Version actuelle : 3.4.2 Développé par CCVB 2000

Fonctionnalités

Scan du réseau

Détection des appareils en ligne sur le réseau local (ping + ports courants)
Adresse IP, nom, adresse MAC et constructeur de chaque appareil
Résolution du nom par plusieurs méthodes : alias personnel, DNS inverse, NetBIOS, mDNS, titre de la page web, puis estimation
Alias personnalisables par double-clic, conservés d'un scan à l'autre
Ports ouverts, système présumé, TTL et latence dans les propriétés
Export des résultats en CSV et en JSON

Boîte à outils

Ping
Traceroute
Diagnostic de connexion (PC, box, internet, DNS, web) avec des conseils
Speed Test intégré avec jauge en temps réel (bêta, encore en développement)

Actions sur un appareil (clic droit)

Ouvrir l'interface web, Bureau à distance (RDP), connexion SSH
Copier l'adresse MAC ou IP
Réveiller avec Wake-on-LAN
Envoyer un message réseau, éteindre à distance (Windows)

Interface

Apparence Windows standard ou mode sombre
Navigateur intégré optionnel
Installation
Version installable

Télécharge le programme d'installation dans la section Releases du dépôt, puis lance-le.

Depuis le code source

Prérequis : Python 3.10 ou plus récent, sous Windows.

python -m pip install pywebview wakeonlan
python network_analyse.py

pywebview (navigateur intégré) et wakeonlan (Wake-on-LAN) sont optionnels : le logiciel fonctionne sans, mais ces deux fonctions seront alors indisponibles.

Créer l'exécutable
python -m pip install pyinstaller
python -m PyInstaller --noconfirm --onefile --windowed --icon=logoSans-titre.ico --name network_analyse network_analyse.py
Confidentialité et connexions externes
Pour identifier le constructeur d'un appareil, le logiciel envoie son adresse MAC au service api.maclookup.app.
Le Speed Test contacte les points d'accès publics du Speed Test de Cloudflare (speed.cloudflare.com).
Les alias et les paramètres sont enregistrés localement dans config_app.json, à côté du programme.
Utilisation responsable

Utilise Network Analyse uniquement sur des réseaux et des appareils que tu administres ou pour lesquels tu as une autorisation. Les fonctions d'extinction à distance et d'envoi de message agissent réellement sur les machines ciblées.

Limites connues
Le Speed Test est en cours de développement : ses résultats peuvent différer de ceux de ton opérateur.
Le scan couvre le sous-réseau local en /24.
Sur un réseau Wi-Fi qui isole les appareils (réseau invité), les adresses MAC ne peuvent pas être lues.
Les fonctions RDP, message réseau et extinction à distance sont réservées à Windows.
Communauté
GitHub : https://github.com/ccvb2000
Reddit : https://www.reddit.com/r/HardwareReseau/
Licence

À choisir (par exemple MIT) : ajoute un fichier LICENSE au dépôt.
