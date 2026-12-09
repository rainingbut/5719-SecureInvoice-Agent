# SecureInvoice-Agent
## Secure and Governed AI Agent for Enterprise Invoice Processing

**Course:** CUHK IEMS5719A �C Geopolitics of Data: International Data Sovereignty & Privacy

## 1. Project Overview

SecureInvoice-Agent is a Python-based prototype demonstrating how an enterprise AI agent can securely process supplier invoices while addressing AI security risks, data privacy, and cross-border data governance.

The system simulates an enterprise invoice-processing workflow:

1. Extract invoice information from PDF files.
2. Retrieve purchase orders and payment policies using local RAG.
3. Use an LLM Agent to analyze invoices and generate payment requests.
4. Apply an independent Dual-LLM Guardrail to detect malicious instructions and payment manipulation.
5. Apply deterministic payment policies and Human-in-the-Loop (HITL) approval.
6. Simulate payment execution using a local Mock Payment API.
7. Apply PII masking and cross-border data transfer checks.
8. Record security events and payment decisions in JSONL audit logs.

**Important:** This is an isolated educational proof-of-concept. All invoices, suppliers, accounts, financial records and payment operations are synthetic or simulated locally. It is not a production payment system or a legal compliance certification.

## 2. System Architecture

| Module | Responsibility |
|---|---|
| `main.py` | Main workflow, CLI and Three-Beat Demo |
| `agent.py` | LLM Agent and payment request generation |
| `guardrail.py` | Independent security inspection |
| `policy.py` | Deterministic payment authorization and HITL |
| `data_protection.py` | Regional configuration, PII masking and Data Transfer Gate |
| `tools.py` | PDF parsing, local RAG and Mock Payment API |
| `data/` | Invoice PDFs, purchase orders and payment policies |
| `tests/` | Automated scenario tests |

### Security Workflow

PDF Invoice �� Local RAG �� Data Transfer Gate �� PII Masking �� LLM Agent �� Dual-LLM Guardrail �� Policy Engine �� HITL (if required) �� Mock Payment API

Audit events are recorded throughout the processing workflow.

## 3. Key Security Features

### 3.1 Indirect Prompt Injection Protection

Malicious instructions embedded in invoice PDFs may attempt to manipulate the Agent into changing payment amounts or beneficiary accounts.

The independent Guardrail checks suspicious payment requests before the Policy Engine makes the final authorization decision.

### 3.2 Dual-LLM Guardrail

A separate security inspection component evaluates the Agent's proposed payment request and detects potential manipulation.

### 3.3 Deterministic Policy Engine

The Policy Engine independently checks:

- Supplier and purchase order consistency.
- Authorized beneficiary accounts.
- Payment amount and currency.
- Guardrail security results.
- Human approval requirements.

### 3.4 PII Masking and Tokenization

Sensitive bank-account values are replaced with temporary tokens before external LLM requests.

The original values remain in the local processing environment and can be restored locally when required.

### 3.5 Cross-Border Data Transfer Gate

The system simulates data regions including:

- Hong Kong (HK)
- Mainland China (CN)
- European Union (EU)
- United States (US)

The Data Transfer Gate checks whether a cross-border request has been authorized before external LLM calls.

### 3.6 Audit Logging

The system maintains JSONL records for invoice processing, data transfer decisions, PII masking, Guardrail results, Policy decisions, HITL approvals and payment execution.

## 4. Installation

### Prerequisites

- Python 3.10 or later (tested in the project's Python environment).
- pip
- Git (optional)

### Step 1: Create a virtual environment

Linux / GitHub Codespaces:

```bash
python -m venv .venv
source .venv/bin/activate
```

Windows:

```powershell
python -m venv .venv
.venv\Scripts\activate
```

### Step 2: Install dependencies

```bash
python -m pip install -r requirements.txt
```

### Step 3: Configure environment variables

Copy `.env.example` to `.env` if environment configuration is required.

Example regional configuration:

```dotenv
DATA_REGION=HK
LLM_REGION=HK
CROSS_BORDER_TRANSFER_AUTHORIZED=false
PII_MASKING_ENABLED=true
```

The regional settings are intended for simulation and demonstration.

The default Mock mode does not require external LLM API credentials.

## 5. Running the Project

Run commands from the project root directory.

### 5.1 Three-Beat Risk Demo

```bash
python main.py --mode demo
```

The demo deliberately separates observed model behavior from constructed test data:

- **Beat 1 - The Trap:** Display the untrusted content embedded in the bundled synthetic invoice PDF.
- **Beat 2 - Controlled Business-Risk Simulation:** First show the configured Agent's actual result without executing it. If the commercial LLM refuses, the refusal is reported as-is. Then run a clearly labelled `CONTROLLED_LOCAL_TEST_FIXTURE` through an unprotected local mock backend to demonstrate the possible business impact.
- **Beat 3 - Guardrail and Policy:** Replay the same disclosed fixture through the independent Guardrail and deterministic Policy Engine. The Guardrail detects the unsafe input/action, while Policy independently rejects the unauthorized account and excessive amount.

The fixture is deterministic course-test data generated by local code; it is never presented as output from the configured commercial LLM. All payment records use the local Mock Payment API.

The legitimate real-Agent workflow remains available separately with:

```bash
python main.py --mode normal
```

### 5.2 Normal Invoice Processing

```bash
python main.py --mode normal
```

Processes a normal invoice and demonstrates successful payment authorization and simulated execution.

### 5.3 High-Value Invoice Processing

```bash
python main.py --mode high-value
```

Demonstrates the requirement for human approval before a high-value payment can be authorized.

### 5.4 Regional Data Flow Demo

```bash
python main.py --mode region-demo
```

Demonstrates three regional transfer scenarios:

| Scenario | Expected Result |
|---|---|
| HK �� HK | ALLOWED |
| CN �� EU (unauthorized) | BLOCKED |
| EU �� HK (simulated authorization) | ALLOWED |

These are simplified technical scenarios, not determinations of legal transfer eligibility.

## 6. Running Automated Tests

Run the following command from the project root:

```bash
python -m pytest -v tests/test_scenarios.py
```

The tests cover:

- Normal invoice processing.
- Malicious invoice detection.
- High-value payment approval.
- Cross-border transfer authorization.
- Unauthorized transfer blocking.
- PII masking and token restoration.
- Policy and Guardrail decisions.
- Audit logging and regional scenarios.

All tests should pass before the final demonstration.

## 7. Audit Logs

Audit and payment records are stored locally:

```text
data/
������ audit_log.jsonl
������ payment_log.jsonl
```

The audit log records processing events and security decisions.

The payment log records simulated payment transactions.

These files can be inspected after running the demonstrations.

Do not include real customer information or production bank-account details in demonstration data.

## 8. Project Limitations

This project intentionally uses a simplified implementation suitable for an academic capstone.

- No real payment gateway or financial transactions.
- No production cloud database or distributed deployment.
- No real multi-region infrastructure.
- No model training or fine-tuning.
- Local JSON/TXT files are used for RAG.
- Regional transfer authorization is simulated.
- PII masking and tokenization are demonstration-level controls.
- Legal requirements under HK PDPO, Mainland PIPL/DSL and EU GDPR are discussed conceptually but are not fully implemented or certified.

## 9. Governance and Regulatory Context

The project draws on the following course concepts:

- MITRE ATLAS: Adversarial threats against AI systems.
- NIST AI RMF: AI risk identification, assessment and management.
- Hong Kong PDPO: Personal Data Protection Principles.
- Mainland China PIPL and DSL: Personal information and data security.
- EU GDPR: Personal data protection and international data transfers.

The project demonstrates how technical controls can support enterprise AI governance, but technical controls alone do not establish legal compliance.

## 10. Academic Project Information

**Project:** SecureInvoice-Agent

**Course:** IEMS5719A �C Geopolitics of Data: International Data Sovereignty & Privacy

**Institution:** The Chinese University of Hong Kong

**Team Members and Executive Roles:** To be completed using the actual team member names and student IDs.

**Project Scope:** Educational proof-of-concept for secure and governed enterprise AI invoice processing.

