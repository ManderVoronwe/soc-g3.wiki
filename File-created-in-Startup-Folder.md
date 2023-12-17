# File created in Startup Folder
## Description :
Cette règle sera levée en cas d'ajout ou modification d'un fichier dans des répertoires destinés à exécuter des programmes au démarrage.
## Criticité
**LOW**
## Outils
Sysmon
## Faux positifs
Lancement de logiciels légitimes au démarrage mis en place à l'installation d'un programme

## Techniques


## Règle
```
index=* source="WinEventLog:Sysmon" 
EventCode=11 
(TargetFilename="C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" 
OR TargetFilename="C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")
```