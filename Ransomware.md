# Description
Cette règle sera levée si un rasomware se produit. Le ransomware est détecté s'il y a une grande quantité de fichiers supprimés

# Criticité

HIGH

# Règle SPL

index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=23
(TargetFilename=".7z" OR TargetFilename=".bmp" OR TargetFilename=".chm" OR TargetFilename=".cmd" OR TargetFilename=".db" OR TargetFilename=".doc*" OR TargetFilename=".gif" OR TargetFilename=".ini" OR TargetFilename=".jpeg" OR TargetFilename=".jpg" OR TargetFilename=".js" OR TargetFilename=".log" OR TargetFilename=".png" OR TargetFilename=".ppt*" OR TargetFilename=".ps1" OR TargetFilename=".rar" OR TargetFilename=".vbs" OR TargetFilename=".xls*" OR TargetFilename="*.zip")
| stats values(TargetFilename) AS deleted_files min(_time) AS firstTime max(_time) AS lastTime count BY Computer, user, EventCode, Image, ProcessID
| where count >= 50