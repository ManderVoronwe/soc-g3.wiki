# Description
Cette règle sera levée si un rasomware se produit. Le ransomware est détecté s'il y a une grande quantité de fichiers supprimés

# Criticité

**HIGH**

# Outils 

Sysmon

# Faux positifs

Action légitime de la part d'un admin

# Règle SPL
```

index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=23
(TargetFilename=".7z" OR TargetFilename=".bmp" OR TargetFilename=".chm" OR TargetFilename=".cmd" OR TargetFilename=".db" OR TargetFilename=".doc*" OR TargetFilename=".gif" OR TargetFilename=".ini" OR TargetFilename=".jpeg" OR TargetFilename=".jpg" OR TargetFilename=".js" OR TargetFilename=".log" OR TargetFilename=".png" OR TargetFilename=".ppt*" OR TargetFilename=".ps1" OR TargetFilename=".rar" OR TargetFilename=".vbs" OR TargetFilename=".xls*" OR TargetFilename="*.zip")
| stats values(TargetFilename) AS deleted_files min(_time) AS firstTime max(_time) AS lastTime count BY Computer, user, EventCode, Image, ProcessID
| where count >= 50
```

# Explication de la règle

Cette règle de recherche utilise les journaux d'événements Sysmon sur Windows pour détecter la suppression de fichiers spécifiques. Elle filtre les événements de suppression en fonction de certains types de fichiers tels que  .7z, .bmp, .chm, .cmd, .db, .doc*, .gif, .ini, .jpeg, .jpg, .js, .log, .png, .ppt*, .ps1, .rar, .vbs, .xls*, et *.zip, regroupe les résultats par différents attributs, et affiche uniquement les cas où plus de 50 fichiers ont été supprimés. Cela aide à repérer des activités potentiellement suspectes ou malveillantes.
