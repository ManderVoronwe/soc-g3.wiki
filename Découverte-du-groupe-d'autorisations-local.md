# Description
Recherche toutes les instances de net.exe, qui ne sont normalement pas utilisées à des fins bénignes.
# Criticité
**MEDIUM**
# Outils
Sysmon
# Faux positifs
Action légitime de la part d'un administrateur
# Règle
```
(index=* 
sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" 
EventCode=1) 
Image="C:\\Windows\\System32\\net.exe" 
AND 
(CommandLine="* user*" 
OR CommandLine="* group*" 
OR CommandLine="* localgroup*" 
OR CommandLine="*get-localgroup*" 
OR CommandLine="*get-ADPrincipalGroupMembership*")
```