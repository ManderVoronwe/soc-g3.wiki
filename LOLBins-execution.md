# **Description**

Cette règle sera levée en cas d'exécution d'un LOLBin.

# **Criticité**

HIGH

# **Outils**

Sysmon

# **Faux positifs**

Action légitime de la part d'un utilisateur ou d'un administrateur

# **Techniques**

index=* ((Image="*cmd.exe" OR Image="*PowerShell.exe" OR Image="*regsvr32.exe" OR Image="*msbuild.exe" OR Image="*certutil.exe" OR Image="*wmic.exe" OR Image="*netsh.exe")
 AND ProcessCommandLine="*-p*"))

# **Explication**

Cette règle utilise les critères suivants pour détecter l'exécution de LOLBins :

* L'image du processus est "cmd.exe", "PowerShell.exe", "regsvr32.exe", "msbuild.exe", "certutil.exe", "wmic.exe" ou "netsh.exe".
* La ligne de commande du processus contient l'argument "-p".

L'argument "-p" est utilisé par de nombreux LOLBins pour exécuter un programme malveillant.

# **Exemple d'événement déclenchant la règle**

```
[Sysmon]
EventID: 1
Source: Sysmon
Image: C:\Windows\System32\cmd.exe
CommandLine: cmd.exe -p calc.exe
```

# **Remarques**

* La liste des LOLBins à surveiller peut être mise à jour régulièrement pour inclure de nouveaux programmes malveillants.
* Il est important de tester la règle sur un environnement de test pour identifier les faux positifs potentiels.