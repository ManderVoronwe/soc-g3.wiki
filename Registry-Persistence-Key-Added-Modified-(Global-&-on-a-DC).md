# Registry Persistence Key Added / Modified (Global & on a DC)
## Description :
Cette règle sera levée en cas d'ajout, renommage ou modification d'une clé de registre dans un chemin réputé comme pouvant être utilisé comme moyen de persistance pour un attaquant.
## Criticité
Sur un DC : **HIGH**

Sur une autre machine : **MEDIUM**
## Outils
Sysmon
## Faux positifs
Mise à jour / lancement de logiciels légitimes au démarrage mis en place à l'installation
## Techniques


## Règle
```
index=* source="WinEventLog:Sysmon" sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" 
(EventCode=12 OR EventCode=13 OR EventCode=14) 
(TargetObject="*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Runonce\\*" 
OR TargetObject="*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\*" 
OR TargetObject="*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Runservices\\*" 
OR TargetObject="*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Runservicesonce\\*" 
OR TargetObject="*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders\\*" 
OR TargetObject="*\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders\\*")
```

La règle est différenciée selon la machine sur laquelle est effectuée la détection (DC ou pas)