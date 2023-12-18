# Detection : 
Remontée d’événements de sécurité par les machines (journaux Windows, journaux Sysmon) ainsi que des équipements de détection réseau (NIDS Suricata) dans notre SIEM Splunk. Un outil de gestion d’incidents (IRIS) est utilisé afin de centraliser les informations liées à nos incidents.

Des requêtes sont effectuées sur les indicateurs relevés (IPs, Hashs, hostnames…) pour contextualiser ce qu’il se passe.

Les événements subissent un tri initial pour écarter les faux positifs. En cas d’incident avéré, il est classifié selon son ordre de priorité et enregistré dans IRIS.

# Enregistrement : 
Saisie des champs et de toutes les informations initiales liées à l’incident dans IRIS et envoi d’une notification au client en cas d’intrusion avérée conformément à la procédure de communication.

# Qualification : 
Un analyste est assigné à l’incident et effectue une phase initiale d’investigation. Le but est d'identifier le type d’incident et son impact sur le système d’information cible puis de communiquer au client si nécessaire.

# Réponse et Remédiation : 
La réponse à incident ne fait pas partie de la prestation effectuée par notre équipe.

Une investigation complémentaire sera effectuée par les équipes afin de pouvoir donner tous les détails nécessaires à la remédiation.

Un plan d’action sera fourni au client, comportant toutes les étapes nécessaires pour contenir la menace et revenir à un comportement nominal.

# Clôture : 
Un incident est clôturé une fois que le client a reçu son rapport d’investigation et sa notification client.

# Responsabilités : 
**SOC :** Détection, Enregistrement, Qualification, Clôture

**Equipe SSI Client :** Réponse, Remédiation

# Sévérité des incidents: 
**LOW :** Impact faible avec un préjudice limité pour le bon fonctionnement de l’entreprise


**MEDIUM :** Impact modéré pouvant compromettre partiellement le bon fonctionnement de l’entreprise


**HIGH :** Compromission avérée ayant un impact critique pouvant compromettre totalement le bon fonctionnement de l’entreprise