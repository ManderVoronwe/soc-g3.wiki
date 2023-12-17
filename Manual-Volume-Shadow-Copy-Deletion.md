# Manual Volume Shadow Copy Deletion
## Description :
Cette règle sera levée en cas de suppression d'une volume shadow copy à l'aide de vssadmin ou wmic, ou bien s'il y a modification de l'espace disque allouée aux VSC
## Criticité
**HIGH**

## Outils
Sysmon / Windows Event Log Security
## Faux positifs
Action légitime de la part d'un admin
## Techniques


## Règle
```
index=* ((EventCode="4688" OR EventCode="1")
 (CommandLine="*vssadmin* *delete* *shadows*" 
 OR CommandLine="*wmic* *shadowcopy* *delete*" 
 OR CommandLine="*vssadmin* *resize* *shadowstorage*")) 
```
