# Description
Détecte une création de « user mode service » où le chemin du fichier de service se trouve dans un dossier de service non commun dans Windows.
# Criticité
**HIGH**
# Outils
Sysmon
# Faux positifs
Action légitime de la part d'un administrateur.
# Règle
```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=4697 Service_File_Name="*\.exe" NOT (Service_File_Name IN ("C:\\Windows\\*", "C:\\Program File*", "C:\\Programdata\\*", "%systemroot%\\*")) Service_Type = "user mode service" 
| stats count min(_time) as firstTime max(_time) as lastTime by EventCode Service_File_Name Service_Name Service_Start_Type Service_Type 
```