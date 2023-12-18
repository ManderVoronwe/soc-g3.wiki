# Description
Recherche toutes les tentatives de connexion réussies en RDP ou lorsqu'une personne disposant de droits de niveau administrateur s'est connectée en RDP.
# Criticité
**HIGH**
# Outils
Sysmon
# Faux positifs
Action légitime de la part d'un administrateur
# Règle
````
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" (EventCode=4624 OR EventCode=4672) Logon_Type=3 NOT user="*$" NOT user="ANONYMOUS LOGON"
| stats  count BY dest src_ip dest_nt_domain user EventCode 
| sort count
````