# Téléchargement via Powershell

## Description

Cette règle sera levée lorsqu'une sera initié depuis Powershell

## Criticité

Sur un DC : **MEDIUM**

Sur une autre machine : **MEDIUM**

## Outils

## Faux positifs

## Techniques

## Règle

Le but ici est de détecter un téléchargement initié dans powershell.

index=* source="WinEventLog:Security"  :ici on spécifie le sourcetype
EventCode=4104 CommandLine="powershell.exe" : ici on renseigne l'event code correspondant en spécifiant que l'on cherche un origine dans powershell
| rex field=CommandLine "Invoke-WebRequest\s(?:-Uri\s(?\S+)\s)" : ici on utilise une expression régulière (rex) pour extraire l'URI (Uri) à partir de la commande Invoke-WebRequest

index=* source="WinEventLog:Sysmon" "EventCode=3"
| search Image="*\powershell.exe"
| table _time Computer User dest_ip

Cette requête nous aide à identifier non seulement quand quelqu'un peut utiliser PowerShell pour télécharger/uploader des fichiers. Cette requête suivante peut être utilisée pour rechercher tout événement ID 3, l'image étant définie sur powershell.exe et l'adresse IP de destination

Sources:
https://www.techtarget.com/searchwindowsserver/tutorial/Query-event-logs-with-PowerShell-to-find-malicious-activity
https://systemweakness.com/powershell-empire-threat-hunting-with-splunk-bfabfaf1dd93
