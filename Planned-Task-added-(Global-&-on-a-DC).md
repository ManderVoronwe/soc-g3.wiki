# Registry Persistence Key Added / Modified (Global & on a DC)
## Description :
Cette règle sera levée en cas d'ajout d'une tâche planifiée sur les machines Windows.
## Criticité
Sur un DC : **HIGH**

Sur une autre machine : **MEDIUM**
## Outils
Sysmon
## Faux positifs
Tâche planifiée légitime
## Techniques


## Règle
```
#SUR UN DC :
source="WinEventLog:Security" EventCode=4698 ComputerName="DC01.reynholm.inc"

#PAS SUR UN DC :
source="WinEventLog:Security" EventCode=4698 ComputerName!="DC01.reynholm.inc"

```

La règle est différenciée selon la machine sur laquelle est effectuée la détection (DC ou pas)