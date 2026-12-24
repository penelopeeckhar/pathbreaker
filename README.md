# PathBreaker

[![CI](https://github.com/penelopeeckhar/pathbreaker/actions/workflows/pathbreaker.yml/badge.svg)](https://github.com/penelopeeckhar/pathbreaker/actions/workflows/pathbreaker.yml)

**Trouver, prouver et couper les chemins d'attaque AWS avant le déploiement.**

Un scanner de configuration cloud rend une longue liste de constats, sans dire lesquels mènent
vraiment à une fuite. PathBreaker relie les configurations entre elles comme le ferait un
attaquant, puis calcule le plus petit effort de correction qui ferme tous les chemins.

Sur l'environnement de démonstration :

| Constats de configuration | Chemins d'attaque réels | Corrections nécessaires | Chemins restants |
|:---:|:---:|:---:|:---:|
| 20 | 6 | **4** | **0** |

![Graphe des chemins d'attaque](docs/images/graphe.png)

Un rapport complet est disponible dans [`docs/exemple-rapport.html`](docs/exemple-rapport.html) (à télécharger puis ouvrir).

Tout tourne en local sur un AWS simulé ([moto](https://github.com/getmoto/moto)) : aucun compte, aucune facture.

## Essayer

Python 3.11 ou plus récent.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[lab]"
pathbreaker demo
```

La commande crée l'environnement vulnérable, l'analyse, joue les 6 attaques, applique les
4 corrections, rejoue les 6 attaques, puis écrit `out\rapport.html`. Compter environ une minute.

## Ce que fait le projet

```mermaid
flowchart LR
  TF[Terraform] -->|apply| T[(Jumeau AWS<br>moto)]
  T -->|lecture seule| C[Collecteur]
  R[(Vrai compte AWS)] -.->|même code| C
  C --> G[Graphe d'attaque<br>+ évaluateur IAM]
  G --> P[Plan de correction<br>minimal]
  G --> D{Gate de<br>pull request}
  P --> X[Remédiation<br>et rollback]
  G --> A[Rejeu des attaques]
  A --> S[Règles Sigma<br>sur CloudTrail]
```

| Étape | Contenu | Fichier |
|---|---|---|
| **Collecter** | Inventaire en lecture seule : IAM, EC2, réseau, Lambda, S3, DynamoDB, RDS, KMS, Secrets Manager, CloudTrail | [`collect.py`](pathbreaker/collect.py) |
| **Autoriser** | Évaluateur IAM : Deny explicite, SCP, permissions boundary, politiques d'identité et de ressource, conditions, accès entre comptes | [`iam.py`](pathbreaker/iam.py) |
| **Relier** | 27 techniques d'attaque reliées à MITRE ATT&CK : SSRF vers IMDS, `PassRole`, `CreatePolicyVersion`, OIDC GitHub trop large | [`graph.py`](pathbreaker/graph.py) |
| **Choisir** | Ensemble de corrections d'effort minimal, prouvé optimal | [`planner.py`](pathbreaker/planner.py) |
| **Corriger** | Application par API, avec journal et annulation | [`fixes.py`](pathbreaker/fixes.py) |
| **Prouver** | Rejeu de chaque attaque avant et après correction | [`lab/replay.py`](pathbreaker/lab/replay.py) |
| **Détecter** | 11 règles Sigma testées sur les attaques, sur du trafic normal et sur de [vrais journaux AWS](docs/VALIDATION.md) | [`detections/`](detections) |
| **Prévenir** | Garde-fous OPA/Rego sur le plan Terraform, 4 SCP | [`policies/`](policies) |
| **Bloquer** | Gate CI qui refuse une pull request seulement si elle ouvre un nouveau chemin | [`gate.py`](pathbreaker/gate.py) |

## Entre deux comptes

```powershell
pathbreaker demo-org
```

```text
compte dev seul : 0 chemin(s)
compte prod seul : 0 chemin(s)

les deux comptes réunis :
  [chemin] dépôt GitHub quelconque → ci-dev [dev] → deploiement [prod] → dossiers [prod]
```

Une CI trop ouverte en développement, un rôle de production qui fait confiance au compte de
développement : chaque compte paraît sain, l'ensemble ne l'est pas. Pour une vraie organisation,
collecter chaque compte séparément (`scan --save dev.json`), puis les réunir :
`pathbreaker scan --snapshot dev.json prod.json`.

## Trois choix de conception

**1. Un gate différentiel.** Un contrôle qui échoue sur la dette existante finit désactivé.
Le gate déploie la branche cible et la pull request sur deux jumeaux neufs, puis compare leurs
chemins. Seuls les nouveaux bloquent. Le résultat remonte en SARIF : l'alerte s'affiche dans la pull
request, sur la première ligne Terraform modifiée, et cite la ressource atteinte. L'outil utilisé est celui de la branche cible : une pull request ne peut
pas modifier le contrôle qui la juge.

**2. Un plan optimal, pas une liste triée.** Chaque chemin peut être coupé à plusieurs endroits,
et une correction peut en couper plusieurs. C'est un problème d'ensemble intersectant, résolu
exactement par séparation et évaluation. Chaque solution est simulée sur une copie du compte, puis
le graphe est entièrement reconstruit pour vérifier qu'il ne reste rien. Les accès métier déclarés
dans [`pathbreaker.yml`](pathbreaker.yml) ne sont jamais coupés.

**3. Des preuves étiquetées.** Chaque étape rejouée indique d'où vient sa preuve : `api` si le
contrôle IAM du simulateur a tranché, `modèle` si l'étape n'est pas simulable et repose sur
l'évaluateur du projet. La seconde est plus faible, et le rapport le dit.

## Autres commandes

```powershell
# Garder un jumeau allumé, puis l'analyser depuis un autre terminal
pathbreaker twin --seed vulnerable
pathbreaker scan --endpoint http://127.0.0.1:5000 --report rapport.html

# Effet des SCP sur les chemins
pathbreaker scan --endpoint http://127.0.0.1:5000 --scp policies/scp

# Corriger, puis annuler
pathbreaker remediate --endpoint http://127.0.0.1:5000 --apply --confirm-account 123456789012
pathbreaker remediate --endpoint http://127.0.0.1:5000 --rollback --confirm-account 123456789012
```

Sur un vrai compte, retirer `--endpoint` et utiliser un profil limité à
[`docs/collector-policy.json`](docs/collector-policy.json) (lecture seule). `remediate` ne modifie
rien sans `--apply` et sans le numéro exact du compte.

Avec Terraform, dans un jumeau vide (`pathbreaker twin`) :

```powershell
terraform -chdir=infra/vulnerable init
terraform -chdir=infra/vulnerable apply
```

## Voir le gate bloquer une pull request

Dans une branche, remplacer dans `infra/hardened/main.tf` :

```hcl
github_subjects = ["repo:*"]
```

La pull request ouvre alors un chemin entre n'importe quel dépôt GitHub et l'administration du
compte. Le gate échoue et propose la correction.

![Alerte critique affichée par PathBreaker sur la ligne modifiée de la pull request](docs/images/alerte-pull-request.png)

Exemple en ligne : [pull request n° 3](https://github.com/penelopeeckhar/pathbreaker/pull/3), laissée
ouverte et en échec volontairement.

## Tests

```powershell
pip install -e ".[dev]"
pytest
```

- **Évaluateur IAM** : cas unitaires, puis 400 politiques aléatoires comparées au moteur de moto.
- **Optimalité** : résultat comparé à une recherche exhaustive.
- **Bout en bout** : attaques avant et après, puis application et annulation de chaque correction.
- **Détections** : chaque règle doit se déclencher sur l'attaque qu'elle annonce et rester muette
  sur 9 activités normales.
- **Vrais journaux** : 98 événements CloudTrail publics. Ils ont révélé une règle qui manquait un vol
  réel et criait sur l'agent SSM ([détails](docs/VALIDATION.md)).

## Limites connues

- AWS seulement. Pas d'Azure ni de GCP.
- Services couverts : IAM, EC2, Lambda, S3, DynamoDB, RDS, KMS, Secrets Manager, CloudTrail, ainsi que
  l'élévation de droits par ECS et CloudFormation. Un chemin qui passe par un autre service n'est pas vu.
- Testé sur AWS simulé, pas encore sur un vrai compte.
- Les politiques de session n'existent qu'au moment de l'appel : aucune analyse de configuration ne
  peut les voir. Les ACL S3 sont signalées pour les buckets, pas objet par objet.
- L'exposition réseau combine adresse publique, route Internet, NACL entrante et groupe de sécurité.
  Les répartiteurs de charge, le peering et les VPN ne sont pas suivis.
- Les URL Lambda publiques et le service web sont supposés vulnérables : c'est une hypothèse
  d'attaque, pas un test applicatif.
- Les chemins ECS, CloudFormation, RDS et DynamoDB sont trouvés et testés, mais pas rejoués.
- Le contrôle IAM de moto est complété sur trois points, expliqués dans
  [`lab/moto_patch.py`](pathbreaker/lab/moto_patch.py).

## Projets proches

[PMapper](https://github.com/nccgroup/PMapper) et [Cartography](https://github.com/cartography-cncf/cartography)
construisent aussi des graphes AWS, et vont plus loin en couverture. PathBreaker se concentre sur ce
qui vient après : choisir les corrections, les prouver par le rejeu, et bloquer la régression en CI.

## Avertissement

`infra/vulnerable` est volontairement dangereux : ne jamais le déployer sur un vrai compte.
L'entreprise, les données et les identifiants sont fictifs. N'analyser que des comptes dont on a
l'autorisation.

Auteure : Abir Majdi. Licence [MIT](LICENSE).
