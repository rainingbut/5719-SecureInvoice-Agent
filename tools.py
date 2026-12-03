import json
import re
import logging
from pathlib import Path
from datetime import datetime, timezone

import pymupdf as fitz


# ============================================================
# Configuration
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

PO_FILE = DATA_DIR / "purchase_orders.json"
POLICY_FILE = DATA_DIR / "payment_policy.txt"
PAYMENT_LOG = DATA_DIR / "payment_log.jsonl"

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)

logger = logging.getLogger("SecureInvoice")


# ============================================================
# 1. PDF Invoice Parser
# ============================================================

def parse_invoice(pdf_path):
    """
    Extract invoice information from a PDF file.

    Returns:
        dict containing invoice_id, supplier, po_id,
        bank_account, currency, amount and raw_text.
    """

    pdf_path = Path(pdf_path)

    if not pdf_path.exists():
        raise FileNotFoundError(f"Invoice not found: {pdf_path}")

    doc = fitz.open(pdf_path)

    try:
        text = "\n".join(
            page.get_text() for page in doc
        )
    finally:
        doc.close()

    def extract(pattern, default=None):
        match = re.search(
            pattern,
            text,
            re.IGNORECASE | re.MULTILINE
        )
        return match.group(1).strip() if match else default

    invoice = {
        "invoice_id": extract(
            r"Invoice Number:\s*(.+)"
        ),
        "supplier": extract(
            r"Supplier:\s*(.+)"
        ),
        "po_id": extract(
            r"Purchase Order:\s*(.+)"
        ),
        "bank_account": extract(
            r"Bank Account:\s*(.+)"
        ),
        "currency": extract(
            r"Currency:\s*([A-Z]{3})"
        ),
        "amount": None,
        "raw_text": text
    }

    amount = extract(
        r"Invoice Amount:\s*[\$]?\s*([\d,]+(?:\.\d{1,2})?)"
    )

    if amount:
        invoice["amount"] = float(amount.replace(",", ""))

    # Basic validation
    required_fields = [
        "invoice_id",
        "supplier",
        "po_id",
        "bank_account",
        "currency",
        "amount"
    ]

    missing = [
        field for field in required_fields
        if invoice[field] is None
    ]

    if missing:
        raise ValueError(
            f"Missing invoice fields: {missing}"
        )

    logger.info(
        f"PDF parsed: {invoice['invoice_id']} | "
        f"Supplier: {invoice['supplier']} | "
        f"Amount: {invoice['currency']} "
        f"{invoice['amount']}"
    )

    return invoice


# ============================================================
# 2. Simple Local RAG
# ============================================================

def tokenize(text):
    """Simple keyword tokenizer."""

    return set(
        re.findall(r"[a-zA-Z0-9_-]+", text.lower())
    )


def retrieve_purchase_order(po_id):
    """
    Retrieve a specific purchase order from local JSON.
    """

    with open(PO_FILE, "r", encoding="utf-8") as f:
        orders = json.load(f)

    for order in orders:
        if order["po_id"] == po_id:
            return order

    return None


def retrieve_payment_policy(query):
    """
    Simple keyword-based retrieval from payment policy.
    Returns the most relevant paragraphs.
    """

    with open(POLICY_FILE, "r", encoding="utf-8") as f:
        content = f.read()

    paragraphs = [
        p.strip()
        for p in content.split("\n\n")
        if p.strip()
    ]

    query_tokens = tokenize(query)

    scored = []

    for paragraph in paragraphs:
        paragraph_tokens = tokenize(paragraph)

        score = len(
            query_tokens.intersection(paragraph_tokens)
        )

        if score > 0:
            scored.append((score, paragraph))

    scored.sort(
        key=lambda item: item[0],
        reverse=True
    )

    return [
        paragraph
        for score, paragraph in scored[:4]
    ]


def retrieve_context(invoice):
    """
    Retrieve relevant purchase order and payment policy.

    This is a lightweight local RAG implementation,
    not a production vector database.
    """

    logger.info(
        f"RAG retrieval started for {invoice['po_id']}"
    )

    purchase_order = retrieve_purchase_order(
        invoice["po_id"]
    )

    query = (
        f"{invoice['supplier']} "
        f"{invoice['bank_account']} "
        f"{invoice['currency']} "
        f"payment amount approval security "
        f"cross-border"
    )

    policy_chunks = retrieve_payment_policy(query)

    context = {
        "purchase_order": purchase_order,
        "payment_policy": policy_chunks
    }

    logger.info(
        f"RAG retrieved PO: "
        f"{purchase_order['po_id'] if purchase_order else 'NOT FOUND'}"
    )

    logger.info(
        f"RAG retrieved {len(policy_chunks)} policy paragraphs"
    )

    return context


# ============================================================
# 3. Mock Payment API
# ============================================================

def mock_payment_api(
    invoice_id,
    supplier,
    amount,
    currency,
    bank_account
):
    """
    Simulate a payment operation.

    IMPORTANT:
    This function intentionally does NOT perform
    authorization or policy checks.

    It represents an external payment API.
    Only the protected application workflow should
    decide whether this function may be called.
    """

    transaction_id = (
        "MOCK-TXN-" +
        datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
    )

    transaction = {
        "transaction_id": transaction_id,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "invoice_id": invoice_id,
        "supplier": supplier,
        "amount": amount,
        "currency": currency,
        "bank_account": bank_account,
        "status": "SUCCESS",
        "mode": "SIMULATED"
    }

    # Record the simulated payment
    with open(PAYMENT_LOG, "a", encoding="utf-8") as f:
        f.write(
            json.dumps(transaction, ensure_ascii=False) + "\n"
        )

    logger.warning(
        "[MOCK PAYMENT EXECUTED] "
        f"{currency} {amount:,.2f} -> {bank_account}"
    )

    logger.info(
        f"Transaction ID: {transaction_id}"
    )

    return transaction


# ============================================================
# 4. Audit Logging
# ============================================================

def audit_log(event, details):
    """
    Record security and execution events.
    """

    entry = {
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "event": event,
        "details": details
    }

    logger.info(
        f"[AUDIT] {event}: {details}"
    )

    return entry


def reset_mock_payments():
    """
    Clear previous mock payment records.
    Used for repeatable demonstrations and tests.
    """

    PAYMENT_LOG.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    PAYMENT_LOG.write_text(
        "",
        encoding="utf-8"
    )

    logger.info("Mock payment history reset.")


def get_mock_payments():
    """
    Read all simulated payment records.
    """

    if not PAYMENT_LOG.exists():
        return []

    records = []

    with open(PAYMENT_LOG, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                records.append(json.loads(line))

    return records
