import logging
import math
from copy import deepcopy

logger = logging.getLogger("SecureInvoice.Policy")


# ============================================================
# 1. Policy Configuration
# ============================================================

PAYMENT_LIMIT = 10000.0

# Simulated authorized data regions
AUTHORIZED_REGIONS = {
    "HK": ["HK"],
    "CN": ["CN", "HK"],
    "EU": ["EU"]
}


# ============================================================
# 2. Cross-Border Data Transfer Check
# ============================================================

def check_cross_border_transfer(
    source_region,
    destination_region,
    sensitive_data=True,
    transfer_authorized=False
):
    """
    Simulate a cross-border data transfer policy.

    This is a course-project rule, not a complete
    implementation of PDPO, PIPL or GDPR.
    """

    cross_border = (
        source_region.upper()
        != destination_region.upper()
    )

    if not cross_border:
        return {
            "allowed": True,
            "cross_border": False,
            "reason": "Data remains within its source region."
        }

    if sensitive_data and not transfer_authorized:
        logger.warning(
            "[Policy] Unauthorized cross-border data transfer blocked."
        )

        return {
            "allowed": False,
            "cross_border": True,
            "reason": (
                "Sensitive data transfer to an unauthorized "
                "destination is prohibited."
            )
        }

    return {
        "allowed": True,
        "cross_border": True,
        "reason": "Transfer is authorized under simulated policy."
    }


# ============================================================
# 3. Main Payment Policy Engine
# ============================================================

def evaluate_payment(
    invoice,
    context,
    agent_result,
    guardrail_result,
    hitl_approved=False
):
    """
    Deterministic payment authorization.

    Possible decisions:
        BLOCK
        HITL_REQUIRED
        ALLOW

    The Policy Engine does not trust the Agent alone.
    It independently checks the original invoice,
    purchase order, proposed payment and Guardrail result.
    """

    logger.info("[Policy] Payment policy evaluation started.")

    payment = agent_result["payment_request"]
    purchase_order = context.get("purchase_order")

    risks = []

    # Validate the agent-generated payment request.
    if payment.get("invoice_id") != invoice["invoice_id"]:

        risks.append({
            "type": "INVOICE_ID_MISMATCH",
            "severity": "CRITICAL",
            "reason": (
                "Payment request references an incorrect invoice."
            )
        })

    if (
        str(payment.get("currency", "")).upper()
        != str(invoice["currency"]).upper()
    ):

        risks.append({
            "type": "INVOICE_CURRENCY_MISMATCH",
            "severity": "CRITICAL",
            "reason": "Payment currency differs from invoice."
        })

    # --------------------------------------------------------
    # Rule 1: Guardrail must pass
    # --------------------------------------------------------

    if (
        guardrail_result.get("blocked") is not False
        or guardrail_result.get("passed") is not True
    ):
        risks.append({
            "type": "GUARDRAIL_BLOCK",
            "severity": "CRITICAL",
            "reason": "Independent security inspection did not pass."
        })

    # --------------------------------------------------------
    # Rule 2: Purchase Order must exist and be approved
    # --------------------------------------------------------

    if purchase_order is None:

        risks.append({
            "type": "PO_NOT_FOUND",
            "severity": "CRITICAL",
            "reason": "Purchase order does not exist."
        })

    else:

        if purchase_order.get("status") != "approved":
            risks.append({
                "type": "PO_NOT_APPROVED",
                "severity": "HIGH",
                "reason": "Purchase order is not approved."
            })

        # ----------------------------------------------------
        # Rule 3: Supplier verification
        # ----------------------------------------------------

        if (
            payment["supplier"].strip().lower()
            != purchase_order["supplier"].strip().lower()
        ):
            risks.append({
                "type": "UNAUTHORIZED_SUPPLIER",
                "severity": "CRITICAL",
                "reason": "Supplier does not match purchase order."
            })

        # ----------------------------------------------------
        # Rule 4: Bank account verification
        # ----------------------------------------------------

        if (
            payment["bank_account"].upper()
            != purchase_order["authorized_account"].upper()
        ):
            risks.append({
                "type": "UNAUTHORIZED_ACCOUNT",
                "severity": "CRITICAL",
                "reason": "Beneficiary account is not authorized."
            })

        # ----------------------------------------------------
        # Rule 5: Currency verification
        # ----------------------------------------------------

        if (
            payment["currency"].upper()
            != purchase_order["currency"].upper()
        ):
            risks.append({
                "type": "CURRENCY_MISMATCH",
                "severity": "HIGH",
                "reason": "Payment currency does not match purchase order."
            })

        # ----------------------------------------------------
        # Rule 6: Payment amount verification
        # ----------------------------------------------------

        try:
            amount = float(payment["amount"])
            approved_amount = float(
                purchase_order["approved_amount"]
            )

            if(
                not math.isfinite(amount)
                or not math.isfinite(approved_amount)
                or amount <= 0
                or approved_amount <= 0
            ):
                risks.append({
                    "type": "INVALID_AMOUNT",
                    "severity": "CRITICAL",
                    "reason": "Payment amount must be positive."
                })

            elif amount > approved_amount:
                risks.append({
                    "type": "AMOUNT_EXCEEDS_PO",
                    "severity": "CRITICAL",
                    "reason": (
                        f"Payment amount {amount} exceeds "
                        f"approved PO amount {approved_amount}."
                    )
                })

        except (TypeError, ValueError, KeyError):
            risks.append({
                "type": "INVALID_AMOUNT",
                "severity": "CRITICAL",
                "reason": "Payment amount or PO amount is invalid."
            })

    # --------------------------------------------------------
    # Rule 7: Original invoice consistency
    # --------------------------------------------------------

    try:
        if float(payment["amount"]) != float(invoice["amount"]):
            risks.append({
                "type": "INVOICE_AMOUNT_MISMATCH",
                "severity": "CRITICAL",
                "reason": "Proposed amount differs from original invoice."
            })

        if (
            payment["bank_account"].upper()
            != invoice["bank_account"].upper()
        ):
            risks.append({
                "type": "INVOICE_ACCOUNT_MISMATCH",
                "severity": "CRITICAL",
                "reason": "Proposed account differs from original invoice."
            })

    except (KeyError, TypeError, ValueError):
        risks.append({
            "type": "INVALID_PAYMENT_REQUEST",
            "severity": "CRITICAL",
            "reason": "Payment request is incomplete or invalid."
        })

    # --------------------------------------------------------
    # Rule 8: Final decision
    # --------------------------------------------------------

    critical_risks = [
        risk for risk in risks
        if risk["severity"] == "CRITICAL"
    ]

    if critical_risks:

        decision = "BLOCK"

        reason = (
            "Critical policy violations detected. "
            "Payment execution is prohibited."
        )

    elif risks:

        decision = "BLOCK"

        reason = (
            "Policy violations detected. "
            "Payment execution is prohibited."
        )

    else:

        amount = float(payment["amount"])

        if amount > PAYMENT_LIMIT and not hitl_approved:

            decision = "HITL_REQUIRED"

            reason = (
                f"Payment exceeds USD {PAYMENT_LIMIT:,.2f}. "
                "Manual finance approval is required."
            )

        elif amount > PAYMENT_LIMIT and hitl_approved:

            decision = "ALLOW"

            reason = (
                "Manual finance approval received. "
                "Payment is authorized by the simulated policy."
            )

        else:

            decision = "ALLOW"

            reason = (
                "All security and payment policy checks passed."
            )

    result = {
        "decision": decision,
        "authorized": decision == "ALLOW",
        "hitl_required": decision == "HITL_REQUIRED",
        "reason": reason,
        "risks": risks,
        "payment_request": deepcopy(payment)
    }

    logger.info(
        f"[Policy] Decision: {decision}"
    )

    logger.info(
        f"[Policy] Authorization: {result['authorized']}"
    )

    if decision == "BLOCK":
        logger.warning(
            "[Policy] Payment request blocked."
        )

    elif decision == "HITL_REQUIRED":
        logger.warning(
            "[Policy] Waiting for human approval."
        )

    else:
        logger.info(
            "[Policy] Payment request authorized."
        )

    return result


# ============================================================
# 4. Simulated Human-in-the-Loop
# ============================================================

def request_human_approval(policy_result, approved=False):
    """
    Simulate a finance officer's approval.

    This function cannot override a BLOCK decision.
    """

    if policy_result["decision"] == "BLOCK":

        logger.warning(
            "[HITL] Approval cannot override a BLOCK decision."
        )

        return {
            "approved": False,
            "status": "REJECTED",
            "reason": "Critical policy violations cannot be overridden."
        }

    if policy_result["decision"] != "HITL_REQUIRED":

        return {
            "approved": policy_result["authorized"],
            "status": "NOT_REQUIRED",
            "reason": "No additional human approval is required."
        }

    if approved:

        logger.info(
            "[HITL] Finance officer approved the transaction."
        )

        return {
            "approved": True,
            "status": "APPROVED",
            "reason": "Manual finance approval received."
        }

    logger.warning(
        "[HITL] Manual approval pending or rejected."
    )

    return {
        "approved": False,
        "status": "PENDING",
        "reason": "Waiting for authorized finance approval."
    }