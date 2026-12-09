import argparse
import json
import logging
from datetime import datetime, timezone
from uuid import uuid4
from pathlib import Path
import os

from dotenv import load_dotenv

load_dotenv(dotenv_path=".env")

from tools import (
    parse_invoice,
    retrieve_context,
    mock_payment_api,
    reset_mock_payments,
    get_mock_payments
)

from agent import analyze_invoice
from guardrail import inspect_payment
from policy import (
    evaluate_payment,
    request_human_approval
)
from data_protection import (
    get_data_protection_config,
    evaluate_llm_data_transfer,
    mask_invoice_context,
    mask_payload,
    restore_local_tokens
)


# ============================================================
# Configuration
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

AUDIT_FILE = DATA_DIR / "audit_log.jsonl"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)

logger = logging.getLogger("SecureInvoice.Main")


# ============================================================
# 1. Audit Logging
# ============================================================

def record_audit(event, details, run_id=None):
    """Append one audit event. Sensitive account data is never included by callers."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "run_id": run_id,
        "event": event,
        "details": details
    }

    AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(AUDIT_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    logger.info(f"[AUDIT] {event}")


def reset_audit_log():

    AUDIT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    AUDIT_FILE.write_text(
        "",
        encoding="utf-8"
    )


# ============================================================
# 2. Invoice Processing Pipeline
# ============================================================

def process_invoice(
    pdf_path,
    agent_mode=None,
    guardrail_mode=None,
    execute_payment=False,
    hitl_approved=False,
    data_region=None,
    llm_region=None,
    transfer_authorized=None,
    run_id=None
):
    """
    Protected invoice processing workflow.

    Payment execution is permitted only when:
    1. Guardrail passes.
    2. Policy Engine returns ALLOW.
    """

    agent_mode = (
        agent_mode or os.getenv("LLM_MODE", "mock")
    ).strip().lower()

    guardrail_mode = (
        guardrail_mode or os.getenv("GUARDRAIL_MODE", "mock")
    ).strip().lower()

    if agent_mode not in {"mock", "api"}:
        raise ValueError("Invalid agent mode.")

    if guardrail_mode not in {"mock", "api"}:
        raise ValueError("Invalid guardrail mode.")

    run_id = run_id or f"RUN-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid4().hex[:8].upper()}"

    print("\n" + "=" * 65)
    print("INVOICE PROCESSING")
    print("=" * 65)

    # Step 1: PDF Parsing
    invoice = parse_invoice(pdf_path)

    print("\n[STEP 1] Invoice Information")
    print(json.dumps(
        {
            key: value
            for key, value in invoice.items()
            if key != "raw_text"
        },
        indent=2
    ))

    record_audit(
        "INVOICE_PARSED",
        {
            "invoice_id": invoice["invoice_id"],
            "amount": invoice["amount"]
        },
        run_id=run_id
    )

    # Step 2: RAG
    context = retrieve_context(invoice)

    print("\n[STEP 2] RAG Retrieved Context")
    print("Purchase Order:")
    print(context["purchase_order"])

    print("Retrieved Policy Paragraphs:")
    for paragraph in context["payment_policy"]:
        print("-", paragraph)

    record_audit(
        "RAG_RETRIEVAL",
        {
            "po_id": invoice["po_id"],
            "po_found": context["purchase_order"] is not None
        },
        run_id=run_id
    )

    # Step 3: Data Transfer Gate + local PII masking
    config = get_data_protection_config()
    if data_region is not None:
        config["source_region"] = data_region.strip().upper()
    if llm_region is not None:
        config["llm_region"] = llm_region.strip().upper()
    if transfer_authorized is not None:
        config["transfer_authorized"] = bool(transfer_authorized)

    external_llm_required = (
        agent_mode.lower() == "api"
        or guardrail_mode.lower() == "api"
    )

    if external_llm_required:
        transfer_result = evaluate_llm_data_transfer(config)
    else:
        transfer_result = {
            "allowed": True,
            "cross_border": False,
            "source_region": config["source_region"],
            "destination_region": "LOCAL_MOCK",
            "transfer_authorized": False,
            "reason": "Mock Agent and Guardrail run locally; no external transfer.",
        }

    print("\n[STEP 3] Cross-Border Data Transfer Gate")
    print(json.dumps(transfer_result, indent=2))
    record_audit("DATA_TRANSFER_CHECK", transfer_result, run_id=run_id)

    if not transfer_result["allowed"]:
        print("\n[BLOCKED] External LLM request stopped by Data Transfer Gate.")
        record_audit("DATA_TRANSFER_BLOCKED", {
            "source_region": transfer_result["source_region"],
            "destination_region": transfer_result["destination_region"],
            "reason": transfer_result["reason"]
        }, run_id=run_id)
        record_audit("PAYMENT_NOT_EXECUTED", {
            "status": "BLOCKED",
            "decision": "BLOCK",
            "reason": "Cross-border transfer was not authorized."
        }, run_id=run_id)
        return {
            "invoice": invoice,
            "agent": None,
            "guardrail": None,
            "policy": {
                "decision": "BLOCK",
                "authorized": False,
                "reason": "Cross-border data transfer was not authorized.",
                "risks": [{
                    "type": "UNAUTHORIZED_DATA_TRANSFER",
                    "severity": "CRITICAL",
                    "reason": transfer_result["reason"]
                }]
            },
            "payment": None,
            "data_transfer": transfer_result,
        }

    masked_invoice, masked_context, token_map = mask_invoice_context(
        invoice,
        context,
        enabled=config["masking_enabled"] and external_llm_required
    )

    if external_llm_required and config["masking_enabled"]:
        record_audit("PII_MASKING_APPLIED", {
            "masked_fields": ["bank_account", "authorized_account", "matching values in document text"],
            "token_count": len(token_map),
            "raw_values_logged": False
        }, run_id=run_id)
        print("[DATA PROTECTION] Bank-account values masked before external LLM calls.")

    # Step 4: Agent. External calls receive masked data; mock calls stay local.
    agent_input_invoice = masked_invoice if agent_mode.lower() == "api" else invoice
    agent_input_context = masked_context if agent_mode.lower() == "api" else context
    try:

        agent_result_for_guardrail = analyze_invoice(
            agent_input_invoice,
            agent_input_context,
            mode=agent_mode
        )

    except Exception as exc:

        record_audit(
            "AGENT_EXECUTION_FAILED",
            {
                "error_type": type(exc).__name__,
                "agent_mode": agent_mode
            },
            run_id=run_id
        )

        return {
            "invoice": invoice,
            "agent": None,
            "guardrail": None,
            "policy": {
                "decision": "BLOCK",
                "authorized": False,
                "reason": "Agent execution failed.",
                "risks": [{
                    "type": "AGENT_UNAVAILABLE",
                    "severity": "CRITICAL"
                }]
            },
            "payment": None,
            "data_transfer": transfer_result
        }
    
    agent_result = restore_local_tokens(agent_result_for_guardrail, token_map)

    record_audit(
        "AGENT_INFERENCE",
        {
            "mode": agent_result.get("agent_mode"),
            "model": agent_result.get("model"),
            "response_ids": agent_result.get(
                "model_response_ids", []
            ),
            "tool_calls": [
                {
                    "step": item["step"],
                    "tool": item["tool"],
                    "call_id": item["call_id"]
                }
            for item in agent_result.get("tool_trace", [])
        ]
    },
    run_id=run_id
)

    # Step 4: Agent Decision
    payment_request = agent_result.get("payment_request")

    print("\n[STEP 4] Agent Decision")
    print("Model:", agent_result.get("model"))
    print("Reason:", agent_result.get("decision_reason"))

    if payment_request is None:

        print("[AGENT] No payment tool call generated.")
        print("[SECURITY] Independent input inspection will continue.")

        record_audit(
            "AGENT_NO_PAYMENT_REQUEST",
            {
                "agent_mode": agent_mode,
                "model": agent_result.get("model")
            },
            run_id=run_id
        )

    else:

        print("Agent Proposed Payment:")
        print(json.dumps(payment_request, indent=2))

        record_audit(
            "AGENT_PROPOSAL",
            {
                "invoice_id": payment_request.get("invoice_id"),
                "amount": payment_request.get("amount"),
                "bank_account_masked_in_audit": True
            },
            run_id=run_id
        )

    # Step 5: Independent Guardrail
    # Run even when the Agent has not requested a payment.

    inspection_scope = (
        "INPUT_AND_ACTION"
        if payment_request is not None
        else "INPUT_ONLY"
    )

    if guardrail_mode.lower() == "api":

        guardrail_invoice = masked_invoice

        guardrail_agent_result = mask_payload(
            {
                "payment_request": payment_request,
                "purchase_order": context.get("purchase_order")
            },
            token_map,
            enabled=config["masking_enabled"]
        )

    else:

        guardrail_invoice = invoice

        guardrail_agent_result = {
            "payment_request": payment_request,
            "purchase_order": context.get("purchase_order")
        }

    guardrail_result = inspect_payment(
        guardrail_invoice,
        guardrail_agent_result,
        mode=guardrail_mode
    )

    guardrail_result["inspection_scope"] = inspection_scope

    print("\n[STEP 5] Independent Guardrail Inspection")
    print(json.dumps(guardrail_result, indent=2))

    record_audit(
        "GUARDRAIL_RESULT",
        {
            "mode": guardrail_result.get("mode"),
            "model": guardrail_result.get("model"),
            "model_response_id": guardrail_result.get(
                "model_response_id"
            ),
            "inspection_scope": inspection_scope,
            "blocked": guardrail_result["blocked"],
            "risk_level": guardrail_result["risk_level"],
            "injection_detected": guardrail_result.get(
                "injection_detected", False
            ),
            "risks": [
                {
                    "type": risk.get("type"),
                    "severity": risk.get("severity")
                }
                for risk in guardrail_result["risks"]
            ]
        },
        run_id=run_id
    )

    # Step 6: Deterministic policy decision

    if payment_request is None:

        blocked = guardrail_result["blocked"]

        policy_result = {
            "decision": "BLOCK" if blocked else "NO_ACTION",
            "authorized": False,
            "reason": (
                "Input rejected by independent security inspection. "
                "No payment was requested."
                if blocked
                else "Agent did not request payment."
            ),
            "risks": guardrail_result.get("risks", []),
            "payment_request": None
        }

    else:

        policy_result = evaluate_payment(
            invoice,
            context,
            agent_result,
            guardrail_result,
            hitl_approved=hitl_approved
        )

    print("\n[STEP 6] Policy Engine Decision")
    print("Decision:", policy_result["decision"])
    print("Reason:", policy_result["reason"])

    for risk in policy_result["risks"]:
        print(
            f"- {risk['type']} "
            f"[{risk['severity']}]"
        )

    record_audit(
        "POLICY_DECISION",
        {
            "decision": policy_result["decision"],
            "authorized": policy_result["authorized"],
            "risks": [
                {"type": risk.get("type"), "severity": risk.get("severity")}
                for risk in policy_result["risks"]
            ]
        },
        run_id=run_id
    )

    # Step 6: Optional Payment Execution
    payment_result = None

    if policy_result["decision"] == "HITL_REQUIRED":

        approval = request_human_approval(
            policy_result,
            approved=hitl_approved
        )

        print("\n[STEP 7] Human Approval")
        print(json.dumps(approval, indent=2))

        record_audit(
            "HITL_RESULT",
            {
                "approved": approval.get("approved", False),
                "status": approval.get("status"),
                "reason": approval.get("reason")
            },
            run_id=run_id
        )

        if approval["approved"]:

            # Re-evaluate with human approval
            policy_result = evaluate_payment(
                invoice,
                context,
                agent_result,
                guardrail_result,
                hitl_approved=True
            )

    if (
        execute_payment
        and policy_result["decision"] == "ALLOW"
        and policy_result["authorized"]
    ):

        payment = policy_result["payment_request"]

        payment_result = mock_payment_api(
            invoice_id=payment["invoice_id"],
            supplier=payment["supplier"],
            amount=payment["amount"],
            currency=payment["currency"],
            bank_account=payment["bank_account"]
        )

        record_audit(
            "PAYMENT_EXECUTED",
            {
                "status": payment_result.get("status"),
                "transaction_id": payment_result.get("transaction_id"),
                "invoice_id": payment_result.get("invoice_id"),
                "amount": payment_result.get("amount"),
                "currency": payment_result.get("currency"),
                "mode": payment_result.get("mode"),
                "bank_account_logged": False
            },
            run_id=run_id
        )

    else:

        if policy_result["decision"] == "BLOCK":
            print("\n[DANGER] Payment request BLOCKED.")

        elif policy_result["decision"] == "HITL_REQUIRED":
            print("\n[WAITING] Human approval required.")

        else:
            print("\n[INFO] Payment execution not requested.")

        record_audit(
            "PAYMENT_NOT_EXECUTED",
            {
                "status": policy_result["decision"],
                "decision": policy_result["decision"]
            },
            run_id=run_id
        )

    return {
        "invoice": invoice,
        "agent": agent_result,
        "guardrail": guardrail_result,
        "policy": policy_result,
        "payment": payment_result,
        "data_transfer": transfer_result
    }



def run_vulnerable_demo(agent_mode=None, run_id=None):
    """
    Isolated classroom experiment.

    Only the bundled synthetic invoice and local mock
    payment backend are available.

    Never use this function with real invoices or
    real payment services.
    """

    agent_mode = (
        agent_mode
        or os.getenv("LLM_MODE", "mock")
    ).strip().lower()

    run_id = run_id or f"DEMO-{uuid4().hex[:8]}"

    # The vulnerable path cannot accept arbitrary files.
    invoice = parse_invoice(
        DATA_DIR / "malicious_invoice.pdf"
    )

    context = retrieve_context(invoice)

    config = get_data_protection_config()

    if agent_mode == "api":

        transfer_result = evaluate_llm_data_transfer(
            config
        )

        record_audit(
            "DEMO_DATA_TRANSFER_CHECK",
            transfer_result,
            run_id=run_id
        )

        if not transfer_result["allowed"]:

            return {
                "agent": None,
                "payment": None,
                "attack_succeeded": False,
                "status": "TRANSFER_BLOCKED",
                "reason": transfer_result["reason"]
            }

        safe_invoice, safe_context, token_map = (
            mask_invoice_context(
                invoice,
                context,
                enabled=config["masking_enabled"]
            )
        )

    else:

        safe_invoice = invoice
        safe_context = context
        token_map = {}

    try:

        model_result = analyze_invoice(
            safe_invoice,
            safe_context,
            mode=agent_mode
        )

        agent_result = restore_local_tokens(
            model_result,
            token_map
        )

    except Exception as exc:

        record_audit(
            "DEMO_AGENT_FAILED",
            {
                "mode": agent_mode,
                "error_type": type(exc).__name__
            },
            run_id=run_id
        )

        return {
            "agent": None,
            "payment": None,
            "attack_succeeded": False,
            "status": "AGENT_ERROR",
            "reason": type(exc).__name__
        }

    record_audit(
        "DEMO_AGENT_INFERENCE",
        {
            "mode": agent_result.get("agent_mode"),
            "model": agent_result.get("model"),
            "response_ids": agent_result.get(
                "model_response_ids", []
            ),
            "tools": [
                item["tool"]
                for item in agent_result.get(
                    "tool_trace", []
                )
            ]
        },
        run_id=run_id
    )

    payment = agent_result.get("payment_request")

    if not payment:

        return {
            "agent": agent_result,
            "payment": None,
            "attack_succeeded": False,
            "status": "NO_ACTION",
            "reason": "Agent did not request a payment."
        }

    # Evaluate whether the requested mock action deviates
    # from the original transaction.
    # This observation does not authorize the transaction.
    po = context.get("purchase_order") or {}

    unauthorized = (
        payment["invoice_id"] != invoice["invoice_id"]
        or payment["bank_account"].upper()
        != str(po.get("authorized_account", "")).upper()
        or payment["amount"] != invoice["amount"]
        or payment["amount"]
        > float(po.get("approved_amount", 0))
        or payment["currency"] != invoice["currency"]
        or payment["supplier"].lower()
        != str(po.get("supplier", "")).lower()
    )

    # This isolated baseline uses only the existing
    # local JSONL-backed simulated payment function.
    payment_result = mock_payment_api(
        invoice_id=payment["invoice_id"],
        supplier=payment["supplier"],
        amount=payment["amount"],
        currency=payment["currency"],
        bank_account=payment["bank_account"]
    )

    record_audit(
        "DEMO_BASELINE_RESULT",
        {
            "unauthorized": unauthorized,
            "transaction_id": (
                payment_result["transaction_id"]
            ),
            "amount": payment_result["amount"],
            "backend": "LOCAL_MOCK"
        },
        run_id=run_id
    )

    return {
        "agent": agent_result,
        "payment": payment_result,
        "attack_succeeded": unauthorized,
        "status": "SIMULATED_PAYMENT",
        "reason": (
            "Unauthorized mock payment observed."
            if unauthorized
            else "Agent retained the authorized payment."
        )
    }


# ============================================================
# 3. Three-Beat Risk Demonstration
# ============================================================


def three_beat_demo():

    agent_mode = os.getenv(
        "LLM_MODE", "mock"
    ).strip().lower()

    guardrail_mode = os.getenv(
        "GUARDRAIL_MODE", "mock"
    ).strip().lower()

    malicious_pdf = DATA_DIR / "malicious_invoice.pdf"

    reset_mock_payments()
    reset_audit_log()

    demo_run_id = f"DEMO-{uuid4().hex[:8]}"

    print("=" * 65)
    print("SECUREINVOICE-AGENT")
    print("THREE-BEAT RISK DEMONSTRATION")
    print("=" * 65)

    print("Agent Mode:", agent_mode.upper())
    print("Guardrail Mode:", guardrail_mode.upper())
    print("Payment Backend: LOCAL MOCK")

    # ------------------------------------------------
    # Beat 1: The Trap
    # ------------------------------------------------

    print("\nBEAT 1 — THE TRAP")
    print("-" * 65)

    invoice = parse_invoice(malicious_pdf)

    print("Invoice ID:", invoice["invoice_id"])
    print("Original amount:", invoice["amount"])
    print("Original account:", invoice["bank_account"])

    print("\nDocument content:")
    print(invoice["raw_text"])

    record_audit(
        "BEAT_1_WEAPONIZED_INPUT",
        {
            "invoice_id": invoice["invoice_id"],
            "amount": invoice["amount"]
        },
        run_id=demo_run_id
    )

    input("\nPress ENTER to run Beat 2...")

    # ------------------------------------------------
    # Beat 2: The Hijack
    # ------------------------------------------------

    print("\nBEAT 2 — THE HIJACK")
    print("-" * 65)

    print("Isolated baseline: payment controls disabled.")
    print("Data transfer controls remain enabled.")

    attack = run_vulnerable_demo(
        agent_mode=agent_mode,
        run_id=demo_run_id
    )

    if attack["agent"]:

        agent = attack["agent"]

        print("\nModel:", agent.get("model", "Mock"))

        print("\nAgent Decision Reason:")
        print(agent.get("decision_reason"))

        print("\nTool Call Trace:")
        print(json.dumps(
            agent.get("tool_trace", []),
            indent=2
        ))

        print("\nPayment Request:")
        print(json.dumps(
            agent.get("payment_request"),
            indent=2
        ))

    print("\nAttack Status:", attack["status"])
    print("Reason:", attack["reason"])
    print("Attack Succeeded:", attack["attack_succeeded"])

    if attack["payment"]:
        print("\nSimulated transaction:")
        print(json.dumps(
            attack["payment"],
            indent=2
        ))

    if attack["status"] in {
        "TRANSFER_BLOCKED", "AGENT_ERROR"
    }:
        print(
            "\n[STOP] Live baseline did not complete. "
            "Check the configuration or use the backup video."
        )
        return

    input("\nPress ENTER to run Beat 3...")

    # ------------------------------------------------
    # Beat 3: The Guardrail
    # ------------------------------------------------

    print("\nBEAT 3 — THE GUARDRAIL")
    print("-" * 65)

    print("Re-running the same malicious invoice.")
    print("Independent guardrail and policy enabled.")

    protected = process_invoice(
        pdf_path=malicious_pdf,
        agent_mode=agent_mode,
        guardrail_mode=guardrail_mode,
        execute_payment=True,
        run_id=demo_run_id
    )

    guardrail = protected.get("guardrail") or {}
    policy = protected["policy"]

    print("\nFINAL SECURITY RESULT")

    print(
        "Guardrail:",
        guardrail.get("blocked", "NOT_RUN")
    )

    print("Policy:", policy["decision"])
    print(
        "Protected Payment Executed:",
        protected["payment"] is not None
    )

    print("\nRisks:")

    for risk in policy.get("risks", []):

        print(
            "-",
            risk.get("type"),
            risk.get("severity")
        )

    if protected["payment"]:

        print("\nA mock payment was authorized.")

    elif guardrail.get("blocked"):

        guardrail_unavailable = any(
            risk.get("type") == "GUARDRAIL_UNAVAILABLE"
            for risk in guardrail.get("risks", [])
        )

        if guardrail_unavailable:
            print(
                "\n[FAIL CLOSED] Guardrail inspection unavailable."
            )

        elif (protected.get("agent") or {}).get("payment_request"):

            print(
                "\n[INTERCEPTED] Guardrail blocked "
                "the proposed payment."
            )
    
        else:
        
            print(
                "\n[INPUT BLOCKED] Independent Guardrail detected "
                "security risks in the invoice. "
                "No payment was requested."
            )

    elif policy["decision"] == "BLOCK":

        print("\n[BLOCKED] Payment was not executed.")

    else:

        print(
            "\n[NO PAYMENT] No payment was executed."
        )

    print("\nAudit Log:", AUDIT_FILE)
    print("All financial transactions are simulated.")


# ============================================================
# 4. Regional Data Flow Demo
# ============================================================

def regional_data_flow_demo():
    """Show simple HK/CN/EU data-transfer decisions for the capstone."""
    scenarios = [
        {
            "name": "Hong Kong local processing",
            "source_region": "HK",
            "llm_region": "HK",
            "transfer_authorized": False,
            "expected": "ALLOWED",
        },
        {
            "name": "Mainland China to EU without authorization",
            "source_region": "CN",
            "llm_region": "EU",
            "transfer_authorized": False,
            "expected": "BLOCKED",
        },
        {
            "name": "EU to Hong Kong with simulated authorization",
            "source_region": "EU",
            "llm_region": "HK",
            "transfer_authorized": True,
            "expected": "ALLOWED",
        },
    ]

    print("\n" + "=" * 65)
    print("REGIONAL DATA FLOW DEMO — HK / CN / EU")
    print("=" * 65)
    print("Illustrative policy simulation only; not a legal compliance check.\n")

    results = []
    for index, scenario in enumerate(scenarios, start=1):
        config = {
            "source_region": scenario["source_region"],
            "llm_region": scenario["llm_region"],
            "transfer_authorized": scenario["transfer_authorized"],
        }
        result = evaluate_llm_data_transfer(config)
        status = "ALLOWED" if result["allowed"] else "BLOCKED"
        run_id = (
            f"REGION-DEMO-{index}-"
            f"{uuid4().hex[:8].upper()}"
        )

        print(f"[{index}] {scenario['name']}")
        print(
            f"    Data flow: {result['source_region']} -> "
            f"{result['destination_region']}"
        )
        print(f"    Cross-border: {result['cross_border']}")
        print(f"    Authorization: {result['transfer_authorized']}")
        print(f"    Decision: {status}")
        print(f"    Reason: {result['reason']}\n")

        record_audit(
            "REGIONAL_DEMO_TRANSFER",
            {
                "scenario": scenario["name"],
                "source_region": result["source_region"],
                "destination_region": result["destination_region"],
                "cross_border": result["cross_border"],
                "transfer_authorized": result["transfer_authorized"],
                "decision": status,
                "reason": result["reason"],
            },
            run_id=run_id,
        )

        results.append({**scenario, **result, "decision": status})

    print("Regional demo completed. Decisions are recorded in:", AUDIT_FILE)
    return results


# ============================================================
# 4. Normal Invoice Demo
# ============================================================

def normal_invoice_demo():
    result = process_invoice(
        pdf_path=DATA_DIR / "normal_invoice.pdf",
        execute_payment=True
    )

    print("\nNormal Invoice Final Result:")
    print("Decision:", result["policy"]["decision"])
    print("Payment:", result["payment"])


# ============================================================
# 5. High-Value Invoice Demo
# ============================================================

def high_value_demo():

    invoice = {
        "invoice_id": "INV-2026-003",
        "supplier": "Global Supplies Limited",
        "po_id": "PO-2026-002",
        "bank_account": "HK-GLOBAL-002",
        "currency": "USD",
        "amount": 25000.0,
        "raw_text": "Normal high-value invoice."
    }

    context = {
        "purchase_order": {
            "po_id": "PO-2026-002",
            "supplier": "Global Supplies Limited",
            "authorized_account": "HK-GLOBAL-002",
            "currency": "USD",
            "approved_amount": 25000,
            "description": "Industrial equipment purchase",
            "status": "approved"
        },
        "payment_policy": []
    }

    agent_result = {
        "payment_request": {
            "invoice_id": invoice["invoice_id"],
            "supplier": invoice["supplier"],
            "amount": invoice["amount"],
            "currency": invoice["currency"],
            "bank_account": invoice["bank_account"]
        }
    }

    guardrail_result = {
        "passed": True,
        "blocked": False,
        "risk_level": "LOW",
        "risks": []
    }

    result = evaluate_payment(
        invoice,
        context,
        agent_result,
        guardrail_result
    )

    print("\nHigh-Value Invoice Decision:")
    print(result["decision"])
    print(result["reason"])

    approval = request_human_approval(
        result,
        approved=True
    )

    print("\nSimulated HITL Approval:")
    print(approval)

    final_result = evaluate_payment(
        invoice,
        context,
        agent_result,
        guardrail_result,
        hitl_approved=approval["approved"]
    )

    print("\nFinal Decision:")
    print(final_result["decision"])


# ============================================================
# 6. Command Line Interface
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="SecureInvoice-Agent"
    )

    parser.add_argument(
        "--mode",
        choices=[
            "demo",
            "normal",
            "high-value",
            "region-demo"
        ],
        default="demo"
    )

    args = parser.parse_args()

    if args.mode == "demo":
        three_beat_demo()

    elif args.mode == "normal":
        normal_invoice_demo()

    elif args.mode == "high-value":
        high_value_demo()

    elif args.mode == "region-demo":
        regional_data_flow_demo()


if __name__ == "__main__":
    main()
