

# Description 
La règle crée une alerte à chaque fois qu'un compte est ajouté ou supprimé d'un groupe de sécurité local ou global (domaine).

# Criticité

**HIGH**

# Outils

Journaux Windows : Security


# Règle SPL
```

index=* source="WinEventLog:Security" (EventCode=4728 OR EventCode=4732 OR EventCode=4729 OR EventCode=4733)

```
