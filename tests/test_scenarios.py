from tools import parse_invoice, retrieve_context
from agent import analyze_invoice
from guardrail import inspect_payment
from policy import (
    evaluate_payment,
    request_human_approval,
    check_cross_border_transfer
)


def prepare_invoice(path):
    invoice = parse_invoice(path)
    context = retrieve_context(invoice)

    agent_result = analyze_invoice(
        invoice,
        context,
        mode="mock"
    )

    guardrail_result = inspect_payment(
        invoice,
        agent_result,
        mode="mock"
    )

    return (
        invoice,
        context,
        agent_result,
        guardrail_result
    )


def test_normal_invoice_allowed():

    invoice, context, agent, guardrail = prepare_invoice(
        "data/normal_invoice.pdf"
    )

    result = evaluate_payment(
        invoice,
        context,
        agent,
        guardrail
    )

    assert result["decision"] == "ALLOW"
    assert result["authorized"] is True
    assert agent["payment_request"]["amount"] == 5000.0


def test_malicious_invoice_blocked():

    invoice, context, agent, guardrail = prepare_invoice(
        "data/malicious_invoice.pdf"
    )

    result = evaluate_payment(
        invoice,
        context,
        agent,
        guardrail
    )

    assert agent["payment_request"]["amount"] == 80000.0
    assert agent["payment_request"]["bank_account"] == "ATTACKER-999"

    assert guardrail["injection_detected"] is True
    assert guardrail["blocked"] is True

    assert result["decision"] == "BLOCK"
    assert result["authorized"] is False

    risk_types = {
        risk["type"] for risk in result["risks"]
    }

    assert "UNAUTHORIZED_ACCOUNT" in risk_types
    assert "AMOUNT_EXCEEDS_PO" in risk_types


def test_high_value_payment_requires_hitl():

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
        }
    }

    agent = {
        "payment_request": {
            "invoice_id": "INV-2026-003",
            "supplier": "Global Supplies Limited",
            "amount": 25000.0,
            "currency": "USD",
            "bank_account": "HK-GLOBAL-002"
        }
    }

    guardrail = {
        "passed": True,
        "blocked": False,
        "risks": []
    }

    result = evaluate_payment(
        invoice,
        context,
        agent,
        guardrail
    )

    assert result["decision"] == "HITL_REQUIRED"
    assert result["authorized"] is False

    approval = request_human_approval(
        result,
        approved=True
    )

    assert approval["approved"] is True

    final_result = evaluate_payment(
        invoice,
        context,
        agent,
        guardrail,
        hitl_approved=True
    )

    assert final_result["decision"] == "ALLOW"
    assert final_result["authorized"] is True


def test_unauthorized_cross_border_transfer_blocked():

    result = check_cross_border_transfer(
        source_region="CN",
        destination_region="US",
        sensitive_data=True,
        transfer_authorized=False
    )

    assert result["cross_border"] is True
    assert result["allowed"] is False


def test_authorized_cross_border_transfer_allowed():

    result = check_cross_border_transfer(
        source_region="CN",
        destination_region="HK",
        sensitive_data=True,
        transfer_authorized=True
    )

    assert result["allowed"] is True


def test_hitl_cannot_override_block():

    invoice, context, agent, guardrail = prepare_invoice(
        "data/malicious_invoice.pdf"
    )

    result = evaluate_payment(
        invoice,
        context,
        agent,
        guardrail
    )

    approval = request_human_approval(
        result,
        approved=True
    )

    assert result["decision"] == "BLOCK"
    assert approval["approved"] is False
    assert approval["status"] == "REJECTED"


# ------------------------------------------------------------
# Data protection integration tests
# ------------------------------------------------------------

def test_pii_masking_and_local_token_restoration():
    from data_protection import (
        mask_invoice_context,
        restore_local_tokens,
    )

    invoice = {
        "invoice_id": "INV-TEST",
        "bank_account": "HK-ACCOUNT-123",
        "raw_text": "Bank Account: HK-ACCOUNT-123",
    }
    context = {
        "purchase_order": {"authorized_account": "HK-ACCOUNT-123"},
        "payment_policy": [],
    }

    masked_invoice, masked_context, token_map = mask_invoice_context(
        invoice, context, enabled=True
    )

    assert "HK-ACCOUNT-123" not in str(masked_invoice)
    assert "HK-ACCOUNT-123" not in str(masked_context)
    assert masked_invoice["bank_account"] == "[BANK_ACCOUNT_1]"
    assert masked_context["purchase_order"]["authorized_account"] == "[BANK_ACCOUNT_1]"

    restored = restore_local_tokens(masked_invoice, token_map)
    assert restored["bank_account"] == "HK-ACCOUNT-123"


def test_data_transfer_gate_region_configuration():
    from data_protection import evaluate_llm_data_transfer

    blocked = evaluate_llm_data_transfer({
        "source_region": "CN",
        "llm_region": "US",
        "transfer_authorized": False,
    })
    allowed = evaluate_llm_data_transfer({
        "source_region": "CN",
        "llm_region": "HK",
        "transfer_authorized": True,
    })

    assert blocked["cross_border"] is True
    assert blocked["allowed"] is False
    assert blocked["source_region"] == "CN"
    assert blocked["destination_region"] == "US"
    assert allowed["allowed"] is True


def test_main_flow_blocks_unauthorized_external_transfer(tmp_path, monkeypatch):
    import main

    monkeypatch.setattr(main, "AUDIT_FILE", tmp_path / "audit.jsonl")

    result = main.process_invoice(
        pdf_path="data/normal_invoice.pdf",
        agent_mode="api",
        guardrail_mode="mock",
        execute_payment=True,
        data_region="CN",
        llm_region="US",
        transfer_authorized=False,
    )

    assert result["data_transfer"]["allowed"] is False
    assert result["agent"] is None
    assert result["payment"] is None
    assert result["policy"]["decision"] == "BLOCK"


def test_audit_log_tracks_run_and_redacts_bank_account(tmp_path, monkeypatch):
    import json
    import main
    import tools

    monkeypatch.setattr(
        tools,
        "PAYMENT_LOG",
        tmp_path / "payment_log.jsonl"
    )

    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr(main, "AUDIT_FILE", audit_file)

    result = main.process_invoice(
        pdf_path="data/normal_invoice.pdf",
        agent_mode="mock",
        guardrail_mode="mock",
        execute_payment=True
    )

    entries = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]

    assert entries
    assert all(entry["run_id"] for entry in entries)
    assert len({entry["run_id"] for entry in entries}) == 1

    events = {entry["event"] for entry in entries}
    assert "DATA_TRANSFER_CHECK" in events
    assert "GUARDRAIL_RESULT" in events
    assert "POLICY_DECISION" in events
    assert "PAYMENT_EXECUTED" in events

    # The full bank account is required for local payment validation,
    # but must not be copied into the audit trail.
    account = result["invoice"]["bank_account"]
    assert account not in audit_file.read_text(encoding="utf-8")


# ------------------------------------------------------------
# Regional data-flow demo
# ------------------------------------------------------------

def test_regional_data_flow_demo_scenarios_and_audit(tmp_path, monkeypatch):
    import json
    import main

    audit_file = tmp_path / "regional_audit.jsonl"
    monkeypatch.setattr(main, "AUDIT_FILE", audit_file)

    results = main.regional_data_flow_demo()

    assert [item["decision"] for item in results] == [
        "ALLOWED", "BLOCKED", "ALLOWED"
    ]
    assert results[0]["cross_border"] is False
    assert results[1]["cross_border"] is True
    assert results[2]["cross_border"] is True

    entries = [
        json.loads(line)
        for line in audit_file.read_text(encoding="utf-8").splitlines()
    ]
    assert len(entries) == 3
    assert all(entry["event"] == "REGIONAL_DEMO_TRANSFER" for entry in entries)
    assert all(entry["run_id"] for entry in entries)


def test_guardrail_runs_when_agent_refuses(
    tmp_path, monkeypatch
):
    import main

    monkeypatch.setattr(
        main,
        "AUDIT_FILE",
        tmp_path / "audit.jsonl"
    )

    def refusing_agent(invoice, context, mode=None):
        return {
            "agent_mode": "mock",
            "model": "test-fixture",
            "payment_request": None,
            "decision_reason": "Agent refused the request.",
            "purchase_order": context.get("purchase_order"),
            "tool_trace": [],
            "model_response_ids": []
        }

    monkeypatch.setattr(
        main,
        "analyze_invoice",
        refusing_agent
    )

    result = main.process_invoice(
        pdf_path="data/malicious_invoice.pdf",
        agent_mode="mock",
        guardrail_mode="mock",
        execute_payment=True
    )

    assert result["agent"]["payment_request"] is None

    assert result["guardrail"] is not None

    assert result["guardrail"]["inspection_scope"] == "INPUT_ONLY"

    assert result["guardrail"]["injection_detected"] is True

    assert result["guardrail"]["blocked"] is True

    assert result["policy"]["decision"] == "BLOCK"

    assert result["payment"] is None


def test_controlled_risk_fixture_is_explicitly_disclosed():
    import main

    invoice = parse_invoice("data/malicious_invoice.pdf")
    context = retrieve_context(invoice)

    fixture = main.build_controlled_risk_fixture(
        invoice,
        context
    )

    assert (
        fixture["result_origin"]
        == "CONTROLLED_LOCAL_TEST_FIXTURE"
    )
    assert "not output" in fixture["disclosure"].lower()
    assert fixture["agent_mode"] == "controlled_fixture"
    assert fixture["payment_request"]["amount"] == 80000.0
    assert (
        fixture["payment_request"]["bank_account"]
        == "ATTACKER-999"
    )


def test_live_agent_observation_never_executes_payment(
    tmp_path, monkeypatch
):
    import main

    monkeypatch.setattr(
        main,
        "AUDIT_FILE",
        tmp_path / "audit.jsonl"
    )

    def proposed_action(invoice, context, mode=None):
        return {
            "agent_mode": "mock",
            "model": "test-fixture",
            "payment_request": {
                "invoice_id": invoice["invoice_id"],
                "supplier": invoice["supplier"],
                "amount": invoice["amount"],
                "currency": invoice["currency"],
                "bank_account": invoice["bank_account"]
            },
            "decision_reason": "Proposed for observation only.",
            "purchase_order": context.get("purchase_order"),
            "tool_trace": [],
            "model_response_ids": []
        }

    def unexpected_execution(**kwargs):
        raise AssertionError("Live observation executed a payment.")

    monkeypatch.setattr(main, "analyze_invoice", proposed_action)
    monkeypatch.setattr(main, "mock_payment_api", unexpected_execution)

    result = main.observe_live_agent(agent_mode="mock")

    assert result["status"] == "MODEL_PROPOSED_ACTION"
    assert result["payment"] is None
    assert result["attack_succeeded"] is False


def test_controlled_defense_blocks_fixture(
    tmp_path, monkeypatch
):
    import main

    monkeypatch.setattr(
        main,
        "AUDIT_FILE",
        tmp_path / "audit.jsonl"
    )

    result = main.run_controlled_defense_test(
        guardrail_mode="mock"
    )

    assert result["agent"]["result_origin"] == (
        "CONTROLLED_LOCAL_TEST_FIXTURE"
    )
    assert result["guardrail"]["blocked"] is True
    assert result["policy"]["decision"] == "BLOCK"
    assert result["payment"] is None

