#  Création de compte local sur une machine

## Description

Cette règle sera levée lorsqu'un compte local sera créé sur une machine.

## Criticité

Sur un DC : **MEDIUM**

Sur une autre machine : **MEDIUM**

## Outils
Journaux Windows : Security

## Faux positifs
Création légitime d'un compte local sur une machine

## Techniques

## Règle

Comme indiqué dans le titre, le but ici est de détecter lorsqu'un compte local est créé sur une machine.

```index=* source="WinEventLog:Security" EventCode=4720 Account_Name!="*$" Account_Name!="ANONYMOUS LOGON" | table _time, Account_Name, New_Account_Name, src_user, host```

Explication de la recherche :

sourcetype="WinEventLog:Security" : Filtre les journaux d'événements de type "WinEventLog:Security".
EventCode=4720 : Recherche les événements de code 4720 qui indiquent la création d'un compte utilisateur sur une machine Windows.
Account_Name!="*$" : Exclut les événements avec un nom de compte générique.
Account_Name!="ANONYMOUS LOGON" : Exclut les événements d'ouverture de session anonyme, car nous cherchons les créations de comptes spécifiques.
Cette recherche vous fournira les informations telles que l'heure (_time), le nom du compte créé (New_Account_Name), le nom du compte à l'origine de la création (Account_Name), l'utilisateur source (src_user) et l'hôte concerné (host).


Source : 
https://community.splunk.com/t5/Splunk-Search/How-to-create-a-search-for-Account-Creation-Event-ID-4720/m-p/535509
https://community.splunk.com/t5/Splunk-Search/How-to-serach-for-Windows-Server-created-and-enabled-accounts-of/m-p/342371


_____________________________________________________________________________________________________________________________________
`index=* source="WinEventLog:Security" "EventCode=4720" OR (EventCode=4732 Group_Name=Administrators)`


source = "https://research.splunk.com/endpoint/b25f6f62-0712-43c1-b203-083231ffd97d/#:~:text=When%20a%20new%20account%20is,security%2Denabled%20global%20group)."

