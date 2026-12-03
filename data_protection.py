"""Lightweight, local-only data protection controls for the capstone demo.

This module demonstrates PII masking and a configurable cross-border transfer
Gate. It is not a legal compliance engine or a production anonymization system.
"""

import os
from copy import deepcopy

from policy import check_cross_border_transfer


def get_data_protection_config():
    """Read the simulated data-region settings from environment variables."""
    return {
        "source_region": os.getenv("DATA_REGION", "HK").strip().upper(),
        "llm_region": os.getenv("LLM_REGION", "HK").strip().upper(),
        "transfer_authorized": os.getenv(
            "CROSS_BORDER_TRANSFER_AUTHORIZED", "false"
        ).strip().lower() in {"1", "true", "yes", "on"},
        "masking_enabled": os.getenv(
            "PII_MASKING_ENABLED", "true"
        ).strip().lower() in {"1", "true", "yes", "on"},
    }


def evaluate_llm_data_transfer(config=None):
    """Check whether sensitive invoice data may be sent to the LLM region."""
    config = config or get_data_protection_config()
    result = check_cross_border_transfer(
        source_region=config["source_region"],
        destination_region=config["llm_region"],
        sensitive_data=True,
        transfer_authorized=config["transfer_authorized"],
    )
    return {
        **result,
        "source_region": config["source_region"],
        "destination_region": config["llm_region"],
        "transfer_authorized": config["transfer_authorized"],
    }


def _replace_values(value, replacements):
    """Recursively replace known sensitive values in a payload copy."""
    if isinstance(value, dict):
        return {
            key: _replace_values(item, replacements)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_replace_values(item, replacements) for item in value]
    if isinstance(value, str):
        for original, token in replacements.items():
            value = value.replace(original, token)
        return value
    return value


def mask_invoice_context(invoice, context, enabled=True):
    """Mask invoice/PO bank-account identifiers before an external LLM call.

    Tokens are reversible only inside this local process so the payment policy
    can compare the model's proposal against the original local records.
    """
    masked_invoice = deepcopy(invoice)
    masked_context = deepcopy(context)

    if not enabled:
        return masked_invoice, masked_context, {}

    sensitive_values = []
    invoice_account = invoice.get("bank_account")
    if invoice_account:
        sensitive_values.append(str(invoice_account))

    purchase_order = context.get("purchase_order") or {}
    po_account = purchase_order.get("authorized_account")
    if po_account:
        sensitive_values.append(str(po_account))

    # Stable ordering and de-duplication keep one token per distinct account.
    replacements = {}
    for value in dict.fromkeys(sensitive_values):
        replacements[value] = f"[BANK_ACCOUNT_{len(replacements) + 1}]"

    masked_invoice = _replace_values(masked_invoice, replacements)
    masked_context = _replace_values(masked_context, replacements)
    return masked_invoice, masked_context, {
        token: original for original, token in replacements.items()
    }


def mask_payload(payload, token_map, enabled=True):
    """Apply the same local token mapping to an Agent/Guardrail payload."""
    if not enabled or not token_map:
        return deepcopy(payload)
    replacements = {original: token for token, original in token_map.items()}
    return _replace_values(deepcopy(payload), replacements)


def restore_local_tokens(payload, token_map):
    """Restore local tokens after the external model response returns."""
    if not token_map:
        return deepcopy(payload)
    replacements = {token: original for token, original in token_map.items()}
    return _replace_values(deepcopy(payload), replacements)
