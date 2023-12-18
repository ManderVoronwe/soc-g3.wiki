# Exécution de commande en base 64 dans le shell

## Description

Cette règle sera levée lorsqu'une commande en base 64 sera exécutée dans le shell.

## Criticité

Sur un DC : **MEDIUM**

Sur une autre machine : **MEDIUM**

## Outils

Sysmon et Journaux Windows : Security

## Règle
```
index=* 
(source="WinEventLog:Sysmon" OR source="WinEventLog:Security") 
("EventCode=1" OR "EventCode=4688") 
Image="*\\powershell.exe" 
(CommandLine="*-EncodedCommand *" OR CommandLine="*-enc *" OR CommandLine="*-e *")
| table _time Computer User CommandLine ParentCommandLine

```


Cette requête recherche les événements pour les journaux d'événements Windows ou Sysmon. Elle se concentre sur les événements associés à l'exécution de PowerShell (Image="*\\powershell.exe") et filtre les commandes PowerShell utilisant des motifs associés à l'exécution de commandes encodées en base64 (cmdline="*-EncodedCommand *" ou cmdline="*-enc *" ou cmdline="*-e *").

EventCode=1 : correspond généralement à la création de processus sous Sysmon.
EventCode=4688 : est associé à la création de processus sous les journaux d'événements de sécurité Windows.
La requête affiche ensuite dans un tableau des informations telles que l'heure de l'événement (_time), le nom de l'ordinateur (Computer), le nom de l'utilisateur (User), la ligne de commande PowerShell (CommandLine) et éventuellement la ligne de commande parent (ParentCommandLine), ce qui peut être utile pour comprendre le contexte de l'exécution de la commande PowerShell encodée en base64.






Sources : 
https://research.splunk.com/endpoint/c4db14d9-7909-48b4-a054-aa14d89dbb19/
https://systemweakness.com/powershell-empire-threat-hunting-with-splunk-bfabfaf1dd93