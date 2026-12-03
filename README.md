# SecureInvoice-Agent

A small, offline-first capstone prototype for demonstrating security and data-governance controls in an enterprise invoice-processing AI Agent. All payment operations use a local Mock Payment API; no real funds or production business systems are involved.

## Workflow

1. Parse a supplier invoice PDF with PyMuPDF.
2. Retrieve a local purchase order and payment-policy text (lightweight keyword RAG).
3. Check the configured source and LLM regions with a Data Transfer Gate before any external LLM call.
4. Mask bank-account identifiers in invoice/PO payloads before external Agent or Guardrail calls. Tokens are restored locally for deterministic payment checks.
5. Run the invoice Agent and independent Dual-LLM Guardrail.
6. Apply deterministic payment policy and HITL thresholds.
7. Execute only through the local Mock Payment API. Audit events share a `run_id` and record decisions/results without writing bank-account values.

The regional transfer rules and masking are teaching simulations, not a complete implementation of PDPO, PIPL, DSL, GDPR, anonymization, or legal transfer mechanisms.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

The default `LLM_MODE=mock` and `GUARDRAIL_MODE=mock` keep the complete demo offline. API modes are optional and require an OpenAI-compatible endpoint and credentials.

## Run

```bash
python main.py --mode demo
python main.py --mode normal
python main.py --mode high-value
python main.py --mode region-demo
```

## Data-region simulation

Configure these values in `.env`:

```dotenv
DATA_REGION=HK
LLM_REGION=HK
CROSS_BORDER_TRANSFER_AUTHORIZED=false
PII_MASKING_ENABLED=true
```

Supported region labels are simple demo labels such as `HK`, `CN`, `EU`, `US`, and `OVERSEAS`. If an external LLM mode is selected and the destination differs from the source, sensitive data transfer is blocked unless `CROSS_BORDER_TRANSFER_AUTHORIZED=true`. This boolean represents a hypothetical prior authorization decision; it does not verify consent, SCCs, a GBA Standard Contract, CAC filing, or any other legal requirement.

Masking is applied to bank-account values in the invoice and PO payload before an external LLM call. Original values remain local and are restored only for local policy evaluation. This is reversible tokenization/pseudonymization for demonstration, not irreversible anonymization.

Run `python main.py --mode region-demo` to show three fixed regional cases: HK to HK (same-region allow), CN to EU (unauthorized cross-border block), and EU to HK (simulated authorized cross-border allow). Each decision is appended to `data/audit_log.jsonl`. These are simplified teaching scenarios, not legal determinations or proof of compliance.

## Audit trail

`data/audit_log.jsonl` stores timestamped events linked by one `run_id` per invoice run. It records the transfer decision, masking, Agent proposal, Guardrail result, Policy decision, HITL result (when needed), and payment outcome. Bank-account values are intentionally omitted from audit details. The separate `payment_log.jsonl` remains a mock transaction record for the payment simulation.

## Tests

Run the test suite with the project-required command:

```bash
python -m pytest -v tests/test_scenarios.py
```

## Main files

- `main.py`: invoice workflow, Three-Beat demo, and audit events.
- `agent.py`: local Mock Agent and optional API Agent.
- `guardrail.py`: independent Mock/API security inspection.
- `policy.py`: deterministic payment policy, HITL, and basic cross-border rule.
- `data_protection.py`: region configuration, Data Transfer Gate adapter, and local PII masking/token restoration.
- `tools.py`: PDF parsing, local RAG, Mock Payment API, and payment log.
- `tests/test_scenarios.py`: scenario and data-protection tests.
