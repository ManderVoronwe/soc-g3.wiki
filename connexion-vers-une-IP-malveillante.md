# Malicious ip detection 
## Description
Cette règle sera levée par la présence dans les log kibana d'un échange aillant pour destination une ip identifier comme malveillante
## Criticité
**MEDIUM**
## Outils
log kibana
## Faux positifs
les IP sont des élément changeant rapidement et des serveur partagé risque d'apparaitre en dans la liste 
## Techniques
### lookup

Récupération d'un feed d'ip malveillante stocké dans un csv sur le serveur  
Puis créé une règle lookup qui nous permet de réaliser des action sur cette liste  
***
### Règle :  
`index=* sourcetype=suricata ` recherche d'une ip utilisation des log suricata  
`| lookup malicious-ip.csv dest_ip output dest_ip` recherche dans le csv  
`| table Événement ` affichage du log si l'ip existe  
***
`index=* sourcetype=suricata `  
`| lookup malicious-ip.csv dest_ip output dest_ip`  
`| table Événement `

### liste 

Récupération d'un feed d'ip malveillante stocké dans un csv sur le serveur  
Puis créé une règle lookup qui nous permet de réaliser des action sur cette liste  
***
### recherche :  
`index=* sourcetype=suricata ` recherche d'une ip utilisation des log suricata  
`| lookup malicious-ip.csv dest_ip output dest_ip` recherche dans le csv  
`| table Événement ` affichage du log si l'ip existe  
***
`index=* sourcetype=suricata `  
`| lookup malicious-ip.csv dest_ip output dest_ip`  
`| table Événement `
