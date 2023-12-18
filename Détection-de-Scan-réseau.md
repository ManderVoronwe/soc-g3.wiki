# Description

Cette règle détecte si un attaquant a scanné un grand nombre de ports et d'adresses IP

# Criticité

**MEDIUM**

# Outils

Suricata

# Faux positifs

# Règle SPL

```

index=suricata | stats dc(dest_port) as num_dest_port dc(dest_ip) as num_dest_ip by src_ip 
| where num_dest_port >100 OR num_dest_ip >100

```

# Explication

Cette règle examine les journaux d'événements Suricata pour détecter des comportements réseau suspects. Elle regroupe les données par adresse IP source et filtre les résultats pour montrer uniquement les adresses IP impliquées dans plus de 100 connexions vers des ports de destination différents ou des adresses IP de destination différentes. Cela aide à identifier des activités réseau potentiellement malveillantes.