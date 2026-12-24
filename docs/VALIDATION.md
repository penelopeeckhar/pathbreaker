# Règles Sigma face à de vrais journaux

Source : [invictus-ir/aws_dataset](https://github.com/invictus-ir/aws_dataset), 2 900 événements
CloudTrail réels et 260 API différentes, produits par une simulation d'attaque avec Stratus Red Team.

## Ce que ce test a corrigé

La règle 01 (identifiants d'une instance utilisés hors du réseau) passait tous les tests du lab. Sur
de vrais journaux, elle se trompait dans les deux sens :

| | Avant | Après |
|---|---:|---:|
| Fausses alertes sur l'agent SSM | 21 | **0** |
| Vol réel d'identifiants détecté | 0 sur 2 événements | **2 sur 2** |

- **Fausses alertes** : l'agent SSM appelle AWS depuis l'adresse publique de l'instance. Il est
  désormais écarté, seulement pour les appels au service SSM.
- **Vol manqué** : la règle excluait toutes les plages privées. Elle n'exclut plus que le réseau
  réellement utilisé, `10.0.0.0/8`.

Le champ `ec2RoleDelivery`, absent du lab, distingue IMDSv1 d'IMDSv2 dans ces journaux. Il a donné
la règle 09, qui repère les mêmes 2 événements sans dépendre d'une adresse IP.

## Résultat complet

| Règle | Alertes | API en cause |
|---|---:|---|
| 01 Identifiants d'une instance EC2 utilisés hors du réseau | 2 | GetCallerIdentity (1), DescribeInstances (1) |
| 02 Identifiants d'une fonction Lambda utilisés hors de Lambda | 0 | - |
| 03 Rôle pris par un dépôt GitHub hors de l'organisation | 0 | - |
| 04 Une instance EC2 prend un autre rôle | 0 | - |
| 05 Modification de droits IAM pouvant donner un accès administrateur | 16 | AttachRolePolicy (6), PutRolePolicy (5), UpdateAssumeRolePolicy (2), CreateAccessKey (2), AttachUserPolicy (1) |
| 06 Fonction Lambda créée ou modifiée hors de la CI | 8 | CreateFunction20150331 (6), UpdateFunctionCode20150331v2 (2) |
| 07 Secret lu avec une clé d'accès d'utilisateur IAM | 60 | GetSecretValue (60) |
| 08 Dossiers patients lus par une identité inattendue | 0 | - |
| 09 Identifiants d'instance obtenus par IMDSv1 | 2 | GetCallerIdentity (1), DescribeInstances (1) |
| 10 Journalisation CloudTrail arrêtée ou réduite | 8 | StopLogging (3), DeleteTrail (3), PutEventSelectors (2) |
| 11 Instantané ou image partagé hors du compte | 6 | ModifyImageAttribute (2), ModifySnapshotAttribute (2), ModifyDBSnapshotAttribute (2) |

Une ligne à 0 veut dire que le jeu de données ne contient pas cette situation, pas que la règle est
validée.

## Limites

- Ces journaux viennent d'une simulation : ils ne mesurent pas le taux de fausses alertes d'une
  entreprise en activité.
- Les adresses IP y sont anonymisées, d'où un attaquant en `192.168.10.20`.
- Les règles 05, 06 et 07 réagissent aussi à la préparation du lab d'origine, faite avec le même
  utilisateur que l'attaque.

## Refaire la mesure

```powershell
git clone https://github.com/invictus-ir/aws_dataset
python scripts/validate_detections.py aws_dataset/CloudTrail
```
