# Description
Recherche les noms des outils de détection de réseau les plus courants. 
# Criticité
**MEDIUM**
# Outils
Sysmon
# Faux positifs
Sur des réseaux où les admins système utilisent ces outils régulièrement cette règle peut être bruyante.
# Règle
```
(index=* 
sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" 
EventCode=1) 
(Image="*tshark.exe" 
OR Image="*windump.exe" 
OR (Image="*logman.exe" 
AND ParentImage!="?" 
AND ParentImage!="C:\\Program Files\\Windows Event Reporting\\Core\\EventReporting.AgentService.exe") 
OR Image="*tcpdump.exe" 
OR Image="*wprui.exe" 
OR Image="*wpr.exe")
```