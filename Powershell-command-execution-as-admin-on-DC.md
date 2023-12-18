# **Description**

Cette règle sera levée en cas d'exécution d'une commande PowerShell en tant qu'administrateur sur le DC.

# **Criticité**

HIGH

# **Outils**

Sysmon

# **Faux positifs**

Action légitime d'un administrateur

# **Techniques**

index=* ((Image="*powershell.exe" OR Image="*pwsh.exe")
 AND ProcessCommandLine="*-Elevated*")
 AND (ProcessCreationUid=0x0 OR ProcessCreationUid=0x1)) ComputerName="DC01.reynholm.inc"

# **Explication**

Cette règle utilise les critères suivants pour détecter l'exécution d'une commande PowerShell en tant qu'administrateur sur le DC :

* L'image du processus est "powershell.exe" ou "pwsh.exe".
* La ligne de commande du processus contient l'argument "-Elevated".
* Le processus est créé par un utilisateur avec un SID de 0 ou 1, qui correspondent respectivement aux SIDs de l'utilisateur NT AUTHORITY\SYSTEM et de l'utilisateur NT AUTHORITY\LocalService.

L'argument "-Elevated" indique que la commande PowerShell est exécutée avec des privilèges d'administrateur.

# **Exemple d'événement déclenchant la règle**

```
[Sysmon]
EventID: 1
Source: Sysmon
Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell.exe -Elevated Get-Process
```