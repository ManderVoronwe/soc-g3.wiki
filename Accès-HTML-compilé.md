# Description
Les adversaires peuvent cacher du code malveillant dans les fichiers HTML compilés .chm. Lorsque ces fichiers sont lus, Windows utilise l'exécutable d'aide HTML nommé hh.exe, qui est la signature de cette analyse.
# Criticité
**HIGH**
# Outils
Sysmon
# Faux positifs
Action légitime de la part d'un administrateur
# Règle
````
(index=* 
sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" 
EventCode=1) 
(Image="C:\\Windows\\system32\\hh.exe" 
OR Image="C:\\Windows\\syswow64\\hh.exe")
````