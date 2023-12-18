# **Description**

Cette règle sera levée en cas d'exécution de mimikatz.

# **Criticité**

HIGH

# **Outils**

Sysmon

# **Faux positifs**

Action légitime de la part d'un utilisateur ou d'un administrateur

# **Techniques**

index=* ((Image="*mimikatz.exe" OR Image="*mimikatz.dll")
 AND ProcessCommandLine="*lsadump*"))

# **Explication**

Cette règle utilise les critères suivants pour détecter l'exécution de mimikatz :

* L'image du processus est "mimikatz.exe" ou "mimikatz.dll".
* La ligne de commande du processus contient l'argument "lsadump".

L'argument "lsadump" est utilisé par mimikatz pour extraire des informations d'authentification de l'ordinateur.

# **Exemple d'événement déclenchant la règle**

```
[Sysmon]
EventID: 1
Source: Sysmon
Image: C:\Users\user\Downloads\mimikatz.exe
CommandLine: mimikatz.exe -k
```