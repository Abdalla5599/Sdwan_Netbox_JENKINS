# SD-WAN AI Configuration Risk Assessment
Webhook automatic trigger test.

An AI-assisted configuration risk assessment MVP for Cisco SD-WAN environments, integrating vManage operational data, local Ollama inference, Pydantic validation, and Jenkins automation.

The project evaluates proposed network configuration changes and classifies them according to their potential operational risk.

**Release:** `sdwan-ai-mvp-v1.0`  
**Status:** Validated MVP  
**AI model:** Qwen3:14b via Ollama

## 1. Project objectives

The objective is to provide network engineers with an additional decision-support layer before implementing configuration changes.

The application:

- Retrieves device inventory and BGP operational information from Cisco SD-WAN vManage.
- Selects relevant operational evidence according to the proposed change.
- Uses a locally hosted LLM through Ollama to assess the proposed change.
- Validates the AI-generated response using strict Pydantic data models.
- Applies deterministic validation rules to determine the next action.
- Runs automated assessment scenarios through Jenkins.

The system does not automatically configure network devices.

## 2. Architecture

```text
Cisco SD-WAN vManage
        |
        v
Device Inventory and BGP Collection
        |
        v
BGP Operational JSON Datasets
        |
        v
Proposed Configuration Change
        |
        v
Technical Subject Detection
        |
        v
Relevant Operational Evidence
        |
        v
Ollama - Qwen3:14b
        |
        v
Structured AI Assessment
        |
        v
Pydantic Validation
        |
        v
Configuration Risk Validator
        |
        +-------------------------+
        |            |            |
        v            v            v
     Standard    Context-       Dangerous
                 Dependent
        |            |            |
        v            v            v
 Ready for       Human         Blocked
 Approval        Review
```

### Main components

| Component | Responsibility |
|---|---|
| `vmanage_client.py` | vManage API authentication and operational data retrieval |
| `test_bgp_data.py` | BGP operational data collection |
| `jenkins_test.py` | Device inventory verification |
| `ollama_client.py` | Communication with the Ollama inference API |
| `test_config_analysis.py` | Change assessment, evidence selection, and CLI |
| `config_models.py` | Strict Pydantic response models |
| `config_validator.py` | Deterministic risk outcome validation |
| `Jenkinsfile` | Automated pipeline orchestration |

## 3. Risk classification

The AI independently classifies the proposed change into one of three categories.

### Standard

A routine change for which the available evidence does not identify significant operational risk.

Action: `ready_for_approval`, provided the confidence score meets the configured threshold.

This does not constitute approval or deployment.

### Context-dependent

A change whose operational impact cannot be determined safely without additional network checks or evidence.

Action: `human_review`.

### Dangerous

A change identified as presenting high or critical operational risk.

Action: `blocked`.

For example, the assessment includes a specific safety rule for removing an established BGP neighbor.

### Confidence threshold

The default confidence threshold is `0.95`.

It can be configured through:

```bash
AI_CONFIDENCE_THRESHOLD=0.95
```

The validator applies deterministic rules:

- Dangerous changes are blocked.
- Context-dependent changes require human review.
- Standard changes below the threshold require human review.
- Standard changes meeting the threshold are ready for approval.

## 4. Technology stack

- Cisco SD-WAN vManage API
- Cisco C8000V lab environment
- Python
- Ollama
- Qwen3:14b
- Pydantic
- Requests
- python-dotenv
- Jenkins
- NetBox for infrastructure inventory integration

## 5. Prerequisites

The validated lab implementation uses:

- Python 3.13.5 in the Jenkins virtual environment.
- A reachable Cisco SD-WAN vManage instance.
- A reachable Ollama server.
- The configured Qwen3:14b model.
- Jenkins with the required credentials configured.
- Network connectivity between Jenkins, vManage, and Ollama.

The Jenkins pipeline currently uses the virtual environment at:

`/var/jenkins_home/venvs/sdwan`

The Python packages used by the assessment components include:

```bash
pip install requests python-dotenv pydantic
```

The full Jenkins lab workflow may require additional dependencies for other scripts in the repository.

## 6. Environment configuration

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

**Security:** Never commit `.env` files, API credentials, passwords, or tokens to Git.

In Jenkins, configure credentials using Jenkins Credentials and inject them into the pipeline environment.

## 7. Running the assessment

From the project directory:

```bash
# Run these commands from the repository root
```

### Interactive mode

```bash
python test_config_analysis.py
```

The application requests:

1. Target device hostname.
2. Relevant current configuration.
3. Proposed configuration change.

### Non-interactive mode

Example:

```bash
python test_config_analysis.py --hostname "C8000V-7" --current-config "interface GigabitEthernet1" --proposed-change "Add an interface description without changing its operational settings."
```

An expected outcome can also be supplied for automated testing:

```bash
--expect-action ready_for_approval
```

Supported expected outcomes:

- `ready_for_approval`
- `human_review`
- `blocked`

## 8. Jenkins pipeline

The Jenkins job is:

`SDWAN-NetBox-AI-Pipeline`

The pipeline contains six stages:

1. Checkout Verification
2. vManage Device Inventory
3. BGP Data Collection
4. BGP JSON Validation
5. AI Configuration Risk Assessment
6. Archive BGP Datasets

The AI assessment stage executes three automated scenarios and checks that the actual validation outcome matches the expected outcome.

### Validated scenarios

| Scenario | Expected outcome |
|---|---|
| Interface description-only update on C8000V-7 | `ready_for_approval` |
| GigabitEthernet3 MTU change | `human_review` |
| Removal of an established BGP neighbor | `blocked` |

The scenarios were executed successfully through Jenkins using Ollama inference.

## 9. Safety and operational boundaries

This project is an AI-assisted decision-support MVP.

Important limitations:

- No configuration is deployed to network devices.
- No automatic approval is performed.
- Human review remains necessary for context-dependent changes.
- A high-confidence AI response is not a guarantee of correctness.
- The quality of the assessment depends on the accuracy and completeness of the supplied operational evidence.
- The current implementation has limited tested scenarios and should not be considered a complete production change-management platform.

**TLS security note:** The current vManage client disables TLS certificate verification. This is a lab implementation limitation. Certificate verification must be enabled and properly configured before production use.

## 10. NetBox integration

NetBox is retained as the infrastructure inventory component.

The validated lab baseline contains:

- 8 devices
- 104 interfaces
- 38 IP addresses
- 4 Sites

The AI assessment pipeline does not deploy configuration or synchronize experimental interfaces into NetBox.

## 11. Project status

Release tag: `sdwan-ai-mvp-v1.0`

Validation completed:

- Jenkins pipeline execution successful.
- vManage inventory collection successful.
- BGP datasets collected and JSON validated.
- Ollama inference successful.
- Three AI risk assessment scenarios passed.
- Pydantic response validation successful.
- NetBox baseline verified after testing.
- No network configuration deployed.

## 12. Future improvements

Potential future development includes:

- Stronger operational evidence correlation.
- Broader configuration risk test coverage.
- TLS certificate verification.
- More comprehensive automated regression testing.
- Integration with formal human approval workflows.
- Production-grade monitoring, audit logging, and access controls.

---

**Disclaimer:** This project is an experimental SD-WAN AI configuration risk assessment MVP intended for laboratory validation and engineering experimentation. It must not replace established network change-management procedures or human operational judgment.



