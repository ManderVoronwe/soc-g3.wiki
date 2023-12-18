# Malicious ip detection 

## liste 

Récupération d'un feed d'ip malveillante stocké dans un csv sur le serveur  
Puis créé une règle lookup qui nous permet de réaliser des action sur cette liste  
***
## recherche :  
`index=* sourcetype=suricata ` recherche d'une ip utilisation des log suricata  
`| lookup malicious-ip.csv dest_ip output dest_ip` recherche dans le csv  
`| table Événement ` affichage du log si l'ip existe  
***
`index=* sourcetype=suricata `  
`| lookup malicious-ip.csv dest_ip output dest_ip`  
`| table Événement `
