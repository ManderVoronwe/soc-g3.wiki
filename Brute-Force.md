# Description

Cette règle détecte les tentatives de brute force sur les comptes.

# Criticité

Si brute force sur compte admin: High
Sinon : Medium

# Outils



# Règle SPL

Compte admin:

(index=* AND Account_Name="r.trenneman" OR Account_Name="j.barber" OR Account_Name="m.moss") AND (EventCode=4624 OR EventCode=4625) 
| bin span=10m _time | stats count(Keywords) as Attempts, count(eval(match(Keywords,"Audit Failure"))) as Failed,
count(eval(match(Keywords,"Audit Success"))) as Success
earliest(_time) as FirstAttempt latest(_time) as LatestAttempt by Account_Name
| where Attempts>=5 AND Failed>=5 AND Success>=0
| eval FirstAttempt=strftime(FirstAttempt,"%x %X") 
| eval LatestAttempt=strftime(LatestAttempt,"%x %X")

Sinon:

index=* (EventCode=4624 OR EventCode=4625) Account_Name="*" NOT Account_Name="-"
| bin span=10m _time | stats count(Keywords) as Attempts, count(eval(match(Keywords,"Audit Failure"))) as Failed,
count(eval(match(Keywords,"Audit Success"))) as Success
earliest(_time) as FirstAttempt latest(_time) as LatestAttempt by Account_Name
| where Attempts>=5 AND Failed>=5 AND Success>=0
| eval FirstAttempt=strftime(FirstAttempt,"%x %X") 
| eval LatestAttempt=strftime(LatestAttempt,"%x %X")

# Explication

Cette recherche Splunk analyse les journaux d'événements Windows pour détecter des comportements d'authentification suspects. Elle regroupe les événements par compte utilisateur, compte le nombre d'essais, de succès et d'échecs d'authentification, puis filtre les résultats pour inclure uniquement les comptes ayant au moins 5 essais, 5 échecs et au moins 1 succès d'authentification au cours d'une période de 10 minutes. Les résultats incluent le moment de la première et de la dernière tentative d'authentification pour chaque compte.
Pour les comptes administrateurs nous avons mis directement les 3 comptes des administrateurs 


