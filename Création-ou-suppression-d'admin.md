

# Description 
La règle crée une alerte à chaque fois qu'un compte admin a été créé ou supprimé

# Criticité

HIGH

# Règle SPL

index=* category="Sensitive Privilege Use" source="WinEventLog:Security" (EventCode=4720 OR EventCode=4726)

index=* source="WinEventLog:Security" EventCode=4732 Group_Name=Administrators)
