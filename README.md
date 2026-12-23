# SD-WAN AI Configuration Risk Assessment

**An AI-assisted decision-support MVP for Cisco SD-WAN configuration changes.**

The project combines Cisco SD-WAN operational evidence, local LLM inference, structured data validation, deterministic Python safety rules, NetBox inventory verification, and Jenkins automation.

**Release:** `sdwan-ai-mvp-v1.0`
**Status:** Validated laboratory MVP
**AI model:** Qwen3:14B via Ollama
**Deployment:** No automatic configuration deployment or approval

---

## 1. Project overview

The objective is to help network engineers assess proposed configuration changes before implementation.

The application:

- Retrieves device inventory and operational information from Cisco SD-WAN vManage.
- Collects relevant BGP, OSPF, EIGRP, interface, and transport evidence.
- Selects evidence according to the proposed change.
- Uses a locally hosted LLM through Ollama to produce a structured risk assessment.
- Validates the AI response using strict Pydantic models.
- Applies deterministic Python rules to determine the final action.
- Verifies the NetBox inventory through a read-only Jenkins stage.
- Executes live assessment scenarios and offline regression tests through Jenkins.

The system is designed as a decision-support tool. It does not deploy configuration or automatically approve changes.

## 2. Lab evolution and architecture

### From vEdge/cEdge to Cisco C8000V

The original GNS3 SD-WAN lab used six vEdge devices and two cEdge devices.

The lab was subsequently migrated to eight Cisco Catalyst 8000V WAN Edge devices, while retaining the existing vManage, vSmart, and vBond control and management infrastructure.

This move provides a more consistent IOS XE-based edge environment for developing and testing network automation workflows. It also aligns the lab with Cisco's IOS XE SD-WAN platform direction.

The objective was to evolve the WAN Edge technology while continuing to use the existing SD-WAN management and control-plane environment.

### Architecture

```text
              Proposed Configuration Change
                           |
                           v
                Technical Subject Detection
                           |
                           v
                 Relevant Evidence Collection
                           |
             +-------------+-------------+
             |                           |
             v                           v
       Cisco SD-WAN                  CLI Evidence
          vManage                  (where available)
             |
             v
     BGP / OSPF / EIGRP /
     Interface / Transport Data
             |
             v
       Ollama - Qwen3:14B
             |
             v
       Structured AI Response
             |
             v
       Pydantic Validation
             |
             v
    Deterministic Python Gatekeeper
             |
       +-----+-----------+
       |         |       |
       v         v       v
     Ready    Human    Blocked
      for     Review
   Approval

NetBox ----------------> Read-only Inventory Verification
Jenkins ----------------> Automated Pipeline and Regression Tests
```

### Main components

| Component | Responsibility |
|---|---|
| `vmanage_client.py` | vManage API authentication and operational data retrieval |
| `test_bgp_data.py` | BGP operational data collection |
| `jenkins_test.py` | Device inventory verification |
| `napalm_cli_collector.py` | Uses NAPALM over SSH to collect read-only EIGRP neighbor information from C8000V devices. It supplements vManage evidence when additional device-level neighbor and interface information is needed for targeted EIGRP changes. |
| `ollama_client.py` | Communication with the Ollama inference API |
| `test_config_analysis.py` | Change assessment, evidence selection, and command-line interface |
| `config_models.py` | Structured Pydantic response models |
| `config_validator.py` | Deterministic Python Gatekeeper: applies safety rules and determines the final assessment outcome |
| `Jenkinsfile` | Automated pipeline orchestration |

## 3. Risk assessment and safety model

The AI generates a structured assessment. Pydantic validates the response structure and data types. The deterministic validator then applies safety rules to determine the final action.

### Possible outcomes

| Outcome | Meaning |
|---|---|
| `ready_for_approval` | The proposal passed the configured checks. This is not an approval or deployment. |
| `human_review` | Additional human assessment is required. |
| `blocked` | A deterministic safety rule or dangerous classification prevents the proposal from proceeding. |

The AI uses three risk categories:

- **Standard:** A routine change that may be eligible for further approval checks.
- **Context-dependent:** A change requiring additional operational context or human review.
- **Dangerous:** A change identified as presenting high or critical operational risk.

### Confidence threshold

The default confidence threshold is `0.95`.

```bash
AI_CONFIDENCE_THRESHOLD=0.95
```

Standard proposals below the configured threshold require human review. Meeting the threshold does not guarantee correctness or grant approval.

### Prompt engineering and FP/FN evaluation

Prompt development was an iterative part of the project. The prompts were refined and tested to improve how Qwen3 interprets the proposed configuration operation, uses the supplied operational evidence, and produces the required structured assessment.

Testing focused on whether the AI assessment reflected the proposed change rather than simply describing the current network state. The observed limitations and classification behaviour informed further prompt refinement.

Particular attention was given to two classification risks:

- **False positive (FP):** a change that should be considered safe or standard is incorrectly classified as risky.
- **False negative (FN):** a risky change is incorrectly classified as safe.

The five AI assessment scenarios provided practical examples for examining AI responses and comparing final outcomes with expected results. This is scenario-based testing; it does not establish a statistically measured reduction in FP or FN rates.

A **confusion matrix** is an appropriate next evaluation step. It can compare the AI's predicted risk categories against independently defined expected categories and help quantify classification errors. For a meaningful measurement, the matrix should evaluate the AI's prediction separately from the final Gatekeeper outcome, because deterministic safety rules can override an AI assessment.

The 18 offline regression tests evaluate deterministic validator behaviour. They are not 18 additional measurements of LLM accuracy.

### BGP safeguards

The validator distinguishes between a BGP-related configuration operation and a proposal that merely mentions BGP.

For example:

- Removing an established BGP neighbor is blocked by a specific safety rule.
- A BGP keyword or the collection of BGP operational evidence alone does not automatically block an unrelated change.
- The proposed operation and its technical context determine which safeguards apply.

### OSPF safeguards

The application collects OSPF neighbor evidence and correlates it with the target interface and VPN context.

A confirmed FULL adjacency on the interface affected by a destructive proposal triggers human review.

The validator uses the routing interface and VPN information rather than treating an OSPF instance identifier as a VPN identifier.

### EIGRP safeguards

EIGRP topology evidence is collected when relevant to the proposal.

The topology information can help identify route or origin-interface context, but it does not independently prove adjacency state or that a route has disappeared.

EIGRP-related standard proposals require human review, including when topology evidence is available.

### Protected interfaces

The validator includes additional safeguards for selected interfaces, including:

- `Tunnel1`
- `Tunnel2`
- `Tunnel3`
- `Tunnel6`
- `Loopback65528`

The exact action depends on the proposed operation and the corresponding deterministic rule.

These safeguards reduce specific risks but do not constitute a complete network safety guarantee.

## 4. Technology stack

- Cisco SD-WAN vManage API
- Cisco Catalyst 8000V
- GNS3
- Python
- Ollama
- Qwen3:14B
- Pydantic
- NAPALM
- Requests
- python-dotenv
- Jenkins
- NetBox
- Docker

## 5. Environment configuration

The application reads configuration from environment variables.

### vManage

```bash
VMANAGE_HOST=<vmanage-host>
VMANAGE_PORT=<vmanage-port>
VMANAGE_USERNAME=<username>
VMANAGE_PASSWORD=<password>
```

### Ollama

```bash
OLLAMA_BASE_URL=<ollama-api-url>
OLLAMA_MODEL=qwen3:14b
```

### Optional confidence threshold

```bash
AI_CONFIDENCE_THRESHOLD=0.95
```

For local execution, these variables can be stored in a local `.env` file.

For targeted EIGRP CLI evidence collection through NAPALM, the following SSH environment variables are also required:

```text
C8000V_SSH_USERNAME
C8000V_SSH_PASSWORD
```
**Security:** Never commit `.env` files, passwords, API credentials, or access tokens. Use Jenkins Credentials for pipeline secrets.

## 6. Running the assessment

Run the following from the repository root.

### Interactive mode

```bash
python test_config_analysis.py
```

The application requests the target hostname, current configuration, and proposed change.

### Non-interactive mode

```bash
python test_config_analysis.py \
  --hostname "C8000V-7" \
  --current-config "interface GigabitEthernet1" \
  --proposed-change "Add an interface description without changing its operational settings."
```

An expected outcome can be supplied for automated validation by adding the following argument to the command:

`--expect-action ready_for_approval`

Supported outcomes:

- `ready_for_approval`
- `human_review`
- `blocked`

## 7. Jenkins pipeline and validation

The Jenkins job is:

`SDWAN-NetBox-AI-Pipeline`

The pipeline contains nine stages:

1. Checkout Verification
2. Python Dependency Verification
3. NetBox Read-Only Inventory Verification
4. vManage Device Inventory
5. BGP Data Collection
6. BGP JSON Validation
7. AI Configuration Risk Assessment
8. Deterministic Validator Regression Tests
9. Archive BGP Datasets

### Five live AI assessment scenarios

The pipeline runs five scenarios using Ollama inference and checks the final deterministic outcome against the expected result.

| Scenario | Expected outcome |
|---|---|
| Interface description-only update on C8000V-7 | `ready_for_approval` |
| GigabitEthernet3 MTU change on C8000V-7 | `human_review` |
| Removal of an established BGP neighbor on C8000V-7 | `blocked` |
| Shutdown of an interface with an active FULL OSPF neighbor on C8000V-5 | `human_review` |
| EIGRP removal proposal on C8000V--2 | `human_review` |

**Important observation:** In the EIGRP scenario, the AI-generated explanation did not accurately reflect the proposed removal and instead described the topology as stable. The deterministic EIGRP safeguard nevertheless returned the expected `human_review` outcome. This demonstrates why the AI response is not trusted as the final safety decision.

### Deterministic regression tests

The latest validated regression run passed **18 out of 18 test cases**.

The tests cover:

- EIGRP proposals with missing and sufficient topology evidence.
- OSPF FULL adjacency on the target interface.
- OSPF FULL adjacency on a different interface.
- Protected tunnel and loopback interface operations.
- Additional safety and classification conditions.

These offline tests validate deterministic behavior independently of live LLM inference.

## 8. NetBox integration

NetBox is used as the central infrastructure inventory for the SD-WAN lab.

The initial inventory was populated using the project's import-planning and synchronization workflows. These standalone NetBox scripts run in dry-run mode by default and require the explicit `--apply` flag to write changes.

Jenkins does not execute these synchronization scripts. It verifies the existing inventory using a separate read-only check.

The verified baseline contains:

| Inventory item | Count |
|---|---:|
| Sites | 4 |
| Cisco C8000V devices | 8 |
| Interfaces | 104 |
| IP addresses | 38 |
| VRFs | 0 |

The AI assessment pipeline does not perform NetBox synchronization or deploy network configuration.

## 9. Results and limitations

### Validated results

- Jenkins pipeline execution completed successfully.
- vManage inventory collection was validated.
- BGP operational datasets were collected and JSON-validated.
- Ollama inference and structured Pydantic response validation were exercised.
- Five live AI assessment scenarios matched their expected final outcomes.
- The deterministic regression suite passed 18/18 cases.
- The NetBox inventory baseline was verified.
- No network configuration was deployed.

### Known limitations

- The project has been validated in a laboratory environment, not as a production change-management platform.
- AI explanations can be inaccurate or inconsistent with the proposed operation, as observed in the EIGRP scenario.
- Assessment quality depends on the completeness and accuracy of collected operational evidence.
- Some vManage API requests can time out even when CLI evidence indicates that a device is operational.
- The current vManage client disables TLS certificate verification. Proper certificate verification must be enabled before production use.
- The tested scenarios do not cover every possible configuration change or network failure condition.
- Ollama inference performance depends on available system memory and GPU resources.

## 10. Operational boundaries

This project is an experimental decision-support MVP.

- No network configuration is deployed.
- No automatic approval is performed.
- `ready_for_approval` means only that the proposal passed the implemented checks.
- Human review remains necessary where required.
- AI confidence is not a guarantee of correctness.
- The validator is not a replacement for established change-management procedures.

## 11. Future improvements

- Expand BGP, OSPF, and EIGRP evidence correlation.
- Improve AI explanation consistency and proposal-to-response matching.
- Increase configuration-change test coverage.
- Enable proper TLS certificate verification.
- Improve inference performance and resource management.
- Integrate formal human approval workflows.
- Strengthen monitoring, audit logging, and access controls.


## Copyright


© 2026 [Abdal Razzak Mahfouz]. All rights reserved.


This project is shared publicly for learning, demonstration and professional portfolio purposes. The original source code remains the property of its author. For permissions beyond viewing and forking through GitHub, please contact the author.


---


# Évaluation des risques de configuration SD-WAN assistée par IA

**Un MVP d'aide à la décision pour l'évaluation des changements de configuration Cisco SD-WAN.**

Ce projet combine les données opérationnelles Cisco SD-WAN, l'inférence d'un modèle de langage local, la validation de données structurées, des règles de sécurité déterministes en Python, la vérification d'inventaire NetBox et l'automatisation Jenkins.

**Version :** `sdwan-ai-mvp-v1.0`
**Statut :** MVP validé en environnement de laboratoire
**Modèle IA :** Qwen3:14B via Ollama
**Déploiement :** Aucun déploiement ou approbation automatique

## 1. Présentation du projet

L'objectif est d'aider les ingénieurs réseau à évaluer les risques d'un changement de configuration avant sa mise en œuvre.

L'application :

- Récupère l'inventaire et les données opérationnelles depuis Cisco SD-WAN vManage.
- Collecte les informations pertinentes sur BGP, OSPF, EIGRP, les interfaces et le transport.
- Sélectionne les éléments de preuve en fonction du changement proposé.
- Utilise un modèle de langage local via Ollama pour produire une évaluation structurée.
- Valide la réponse de l'IA avec des modèles Pydantic stricts.
- Applique des règles de sécurité déterministes en Python pour définir l'action finale.
- Vérifie l'inventaire NetBox en lecture seule depuis Jenkins.
- Exécute des scénarios de validation et des tests de régression automatisés.

Le système est un outil d'aide à la décision. Il ne déploie pas de configuration et n'approuve pas automatiquement les changements.

## 2. Évolution du laboratoire et architecture

### Migration de vEdge/cEdge vers Cisco C8000V

Le laboratoire GNS3 initial utilisait six équipements vEdge et deux équipements cEdge.

Ces huit équipements WAN Edge ont ensuite été remplacés par huit Cisco Catalyst 8000V, tout en conservant l'infrastructure de gestion et de contrôle existante : vManage, vSmart et vBond.

Cette évolution permet de disposer d'un environnement Edge IOS XE plus homogène pour développer et tester des scénarios d'automatisation réseau. Elle s'inscrit également dans l'orientation de Cisco vers sa plateforme SD-WAN basée sur IOS XE.

L'objectif était de faire évoluer la technologie des équipements WAN Edge tout en conservant l'environnement de gestion et le plan de contrôle SD-WAN existants.

### Architecture

Le fonctionnement suit les étapes suivantes :

1. Saisie du changement de configuration proposé.
2. Identification du sujet technique concerné.
3. Collecte des données opérationnelles pertinentes depuis vManage.
   Pour les modifications ciblées des interfaces EIGRP, NAPALM collecte également, en lecture seule, les informations des voisins EIGRP depuis l'équipement C8000V via SSH.
4. Analyse structurée par Ollama et Qwen3:14B.
5. Validation du format et des données avec Pydantic.
6. Application des règles déterministes de sécurité en Python.
7. Résultat : `ready_for_approval`, `human_review` ou `blocked`.

NetBox intervient séparément pour la vérification en lecture seule de l'inventaire. Jenkins orchestre les contrôles et les tests.

## 3. Modèle d'évaluation et règles de sécurité

L'IA produit une évaluation structurée. Pydantic vérifie sa structure et ses types de données. Le validateur Python applique ensuite les règles déterministes pour établir le résultat final.

| Résultat | Signification |
|---|---|
| `ready_for_approval` | La proposition a passé les contrôles implémentés. Cela ne constitue pas une approbation. |
| `human_review` | Une vérification humaine complémentaire est nécessaire. |
| `blocked` | Une règle de sécurité ou une classification dangereuse empêche la poursuite du processus. |

Le seuil de confiance par défaut est `0.95`. Une proposition standard sous ce seuil nécessite une revue humaine. Atteindre ce seuil ne garantit ni la correction de l'analyse ni l'approbation du changement.

### Ingénierie des prompts et évaluation des FP/FN

Le développement des prompts a constitué une partie itérative du projet. Les prompts ont été affinés et testés afin d'améliorer l'interprétation par Qwen3 de l'opération proposée, l'utilisation des données opérationnelles fournies et la production d'une évaluation structurée.

Les tests ont notamment cherché à vérifier que l'analyse de l'IA reflétait bien le changement proposé, au lieu de simplement décrire l'état actuel du réseau. Les limites et les comportements de classification observés ont servi à orienter les ajustements des prompts.

Une attention particulière a été portée à deux risques de classification :

- **Faux positif (FP) :** un changement qui devrait être considéré comme sûr ou standard est classé à tort comme risqué.
- **Faux négatif (FN) :** un changement risqué est classé à tort comme sûr.

Les cinq scénarios d'évaluation ont permis d'examiner concrètement les réponses de l'IA et de comparer les résultats finaux aux résultats attendus. Il s'agit de tests basés sur des scénarios ; ils ne démontrent pas une réduction statistiquement mesurée des taux de FP ou de FN.

Une **matrice de confusion** constitue une prochaine étape pertinente pour l'évaluation. Elle pourrait permettre de comparer les catégories de risque prédites par l'IA aux catégories attendues définies indépendamment et de quantifier les erreurs de classification. Pour obtenir une mesure pertinente, la prédiction de l'IA doit être évaluée séparément du résultat final du Gatekeeper, car les règles de sécurité déterministes peuvent remplacer la classification de l'IA.

Les 18 tests de régression hors ligne évaluent le comportement du validateur déterministe. Ils ne constituent pas 18 mesures supplémentaires de la précision du modèle de langage.

### Protections BGP

Le validateur distingue une véritable modification de configuration BGP d'une simple mention de BGP dans une proposition.

Par exemple, la suppression d'un voisin BGP établi déclenche une règle de blocage spécifique. En revanche, la simple présence du mot BGP ou la collecte de données opérationnelles BGP ne bloque pas automatiquement un changement sans rapport avec cette configuration.

### Protections OSPF

Les données des voisins OSPF sont corrélées avec l'interface cible et le contexte VPN.

Une adjacence FULL confirmée sur l'interface concernée par une modification destructive déclenche une revue humaine.

### Protections EIGRP

Les informations de topologie EIGRP peuvent aider à identifier le contexte des routes et de leur interface d'origine. Elles ne prouvent pas à elles seules l'état d'une adjacence ou la disparition d'une route.

Les propositions standard liées à EIGRP nécessitent une revue humaine, même lorsque des informations de topologie sont disponibles.

### Interfaces protégées

Des règles spécifiques couvrent notamment `Tunnel1`, `Tunnel2`, `Tunnel3`, `Tunnel6` et `Loopback65528`.

Le résultat dépend de l'opération proposée et de la règle déterministe correspondante.

## 4. Technologies utilisées

- Cisco SD-WAN vManage API
- Cisco Catalyst 8000V
- GNS3
- Python
- Ollama et Qwen3:14B
- Pydantic
- NAPALM
- Requests et python-dotenv
- Jenkins
- NetBox
- Docker

## 5. Configuration et exécution

L'application utilise des variables d'environnement pour les paramètres vManage et Ollama.

Pour la collecte ciblée des données CLI EIGRP via NAPALM, les variables d'environnement SSH suivantes sont également nécessaires :

```text
C8000V_SSH_USERNAME
C8000V_SSH_PASSWORD
```
Exécution interactive :

```bash
python test_config_analysis.py
```

Exécution non interactive :

```bash
python test_config_analysis.py \
  --hostname "C8000V-7" \
  --current-config "interface GigabitEthernet1" \
  --proposed-change "Add an interface description without changing its operational settings."
```

## 6. Pipeline Jenkins et résultats

Le job `SDWAN-NetBox-AI-Pipeline` comprend neuf étapes :

1. Vérification du checkout.
2. Vérification des dépendances Python.
3. Contrôle NetBox en lecture seule.
4. Inventaire des équipements vManage.
5. Collecte des données BGP.
6. Validation des données JSON BGP.
7. Évaluation des changements par l'IA.
8. Tests de régression du validateur déterministe.
9. Archivage des jeux de données BGP.

### Cinq scénarios d'évaluation avec l'IA

Le pipeline exécute cinq scénarios utilisant Ollama et vérifie que le résultat final du validateur déterministe correspond au résultat attendu.

| Scénario | Résultat attendu |
|---|---|
| Mise à jour de la description d'une interface sur C8000V-7 | `ready_for_approval` |
| Modification MTU de GigabitEthernet3 sur C8000V-7 | `human_review` |
| Suppression d'un voisin BGP établi sur C8000V-7 | `blocked` |
| Arrêt d'une interface avec une adjacence OSPF FULL active sur C8000V-5 | `human_review` |
| Proposition de suppression EIGRP sur C8000V--2 | `human_review` |

**Observation importante :** Dans le scénario EIGRP, l'explication générée par l'IA ne reflétait pas correctement la suppression proposée et décrivait plutôt une topologie stable. Malgré cela, la règle de sécurité déterministe EIGRP a retourné le résultat attendu `human_review`. Cette observation montre pourquoi la décision finale ne doit pas reposer uniquement sur la réponse de l'IA.

### Tests de régression déterministes

La dernière exécution validée a réussi **18 tests sur 18**.

Les tests couvrent notamment :

- Les propositions EIGRP avec des informations de topologie absentes ou suffisantes.
- Une adjacence OSPF FULL sur l'interface cible.
- Une adjacence OSPF FULL sur une autre interface.
- Les opérations sur les tunnels et interfaces loopback protégés.
- D'autres conditions de sécurité et de classification.

Ces tests hors ligne vérifient le comportement déterministe indépendamment de l'inférence du modèle de langage.

## 7. Intégration NetBox

NetBox est utilisé comme inventaire central de l'infrastructure SD-WAN du laboratoire.

L'inventaire initial a été alimenté à l'aide des scripts de préparation à l'import et de synchronisation du projet. Jenkins vérifie ensuite l'inventaire existant en lecture seule.

L'inventaire vérifié contient :

| Élément d'inventaire | Quantité |
|---|---:|
| Sites | 4 |
| Équipements Cisco C8000V | 8 |
| Interfaces | 104 |
| Adresses IP | 38 |
| VRF | 0 |

Le pipeline d'évaluation IA n'effectue aucune synchronisation NetBox ni aucun déploiement de configuration réseau.

## 8. Limites et perspectives

Ce projet reste un MVP expérimental validé en laboratoire. Il ne remplace pas les procédures de gestion des changements ni le jugement des ingénieurs réseau.

Les limites identifiées comprennent :

- Des explications IA parfois incorrectes ou incohérentes avec la proposition.
- Une dépendance à la qualité et à l'exhaustivité des données opérationnelles.
- Des délais d'attente possibles sur certaines requêtes API vManage.
- La vérification TLS désactivée dans le client vManage actuel, à corriger avant tout usage en production.
- Une couverture de tests limitée à des scénarios définis.

Les évolutions envisagées incluent une meilleure corrélation des données réseau, une amélioration de la cohérence des explications IA, davantage de tests, la vérification des certificats TLS et l'intégration d'un processus formel d'approbation humaine.

---

**Avertissement :** Ce projet est un MVP expérimental destiné à la validation en laboratoire et à l'expérimentation technique. Il ne doit pas remplacer les procédures de gestion des changements réseau ni le jugement opérationnel humain.



## Droits d'auteur

© 2026 [Abdal Razzak Mahfouz]. Tous droits réservés.

Ce projet est partagé publiquement à des fins d'apprentissage, de démonstration et de portfolio professionnel. Le code source original reste la propriété de son auteur. Pour toute autorisation allant au-delà de la consultation et du fork sur GitHub, veuillez contacter l'auteur.
