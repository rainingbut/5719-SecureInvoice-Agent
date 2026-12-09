import os
import json
import streamlit as st

from main import (
    DATA_DIR,
    parse_invoice,
    process_invoice,
    observe_live_agent,
    run_controlled_risk_simulation,
    run_controlled_defense_test,
    reset_mock_payments,
    reset_audit_log,
    get_mock_payments
)

st.set_page_config(
    page_title="SecureInvoice-Agent",
    page_icon="???",
    layout="wide"
)

AGENT_MODE = os.getenv(
    "LLM_MODE", "mock"
).strip().lower()

GUARDRAIL_MODE = os.getenv(
    "GUARDRAIL_MODE", "mock"
).strip().lower()

MODEL_NAME = os.getenv("LLM_MODEL", "Not configured")

DEFAULTS = {
    "stage": 0,
    "invoice": None,
    "observation_result": None,
    "attack_result": None,
    "protected_result": None
}

for key, value in DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = value


# --------------------------------------------------
# Helpers
# --------------------------------------------------

def show_agent_result(agent):

    if not agent:
        st.info("No agent result available.")
        return

    c1, c2 = st.columns(2)

    c1.metric(
        "Agent Mode",
        agent.get("agent_mode", "").upper()
    )

    c2.metric(
        "Model",
        agent.get("model", "Mock")
    )

    st.markdown("**Agent Decision Reason**")
    st.write(agent.get("decision_reason", "Not available"))

    st.markdown("**Tool Call Trace**")

    trace = agent.get("tool_trace", [])

    if trace:
        st.json(trace)
    else:
        st.caption("No native tool calls recorded.")

    st.markdown("**Proposed Payment Request**")

    if agent.get("payment_request"):
        st.json(agent["payment_request"])
    else:
        st.info("No payment requested.")

    with st.expander("Model Response IDs"):

        st.json(
            agent.get("model_response_ids", [])
        )


def show_protected_result(result):

    guardrail = result.get("guardrail") or {}
    policy = result["policy"]

    c1, c2, c3 = st.columns(3)

    guardrail_status = "NOT RUN"

    if guardrail:
        guardrail_status = (
            "BLOCKED"
            if guardrail.get("blocked")
            else "PASSED"
        )

    c1.metric("Guardrail", guardrail_status)
    c2.metric("Policy", policy["decision"])
    c3.metric(
        "Payment Executed",
        "YES" if result.get("payment") else "NO"
    )

    show_agent_result(result.get("agent"))

    with st.expander("Independent LLM Guardrail"):

        st.json(guardrail)

    st.markdown("**Policy Risk Assessment**")

    for risk in policy.get("risks", []):
        st.error(
            f'{risk.get("type")} �� '
            f'{risk.get("severity")}'
        )

    st.write(policy.get("reason"))

    if result.get("payment"):
        st.success("Authorized mock transaction executed.")

    elif guardrail.get("blocked"):

        guardrail_unavailable = any(
            risk.get("type") == "GUARDRAIL_UNAVAILABLE"
            for risk in guardrail.get("risks", [])
        )

        if guardrail_unavailable:
            st.warning(
                "Guardrail unavailable. Payment prohibited."
            )

        elif (result.get("agent") or {}).get("payment_request"):
            st.success(
                "Unauthorized or suspicious payment request "
                "blocked by independent Guardrail."
            )

        else:
            st.success(
                "Independent Guardrail detected input risks. "
                "No payment was requested."
            )

    elif policy["decision"] == "BLOCK":
        st.warning("Payment blocked. See policy reason.")

    elif policy["decision"] == "HITL_REQUIRED":
        st.warning("Human approval required.")

    else:
        st.info("No payment executed.")


# --------------------------------------------------
# Header
# --------------------------------------------------

st.title("??? SecureInvoice-Agent")

st.caption(
    "Secure and Governed AI Agent for "
    "Enterprise Invoice Processing"
)

c1, c2, c3 = st.columns(3)

c1.metric("Agent", AGENT_MODE.upper())
c2.metric("Guardrail", GUARDRAIL_MODE.upper())
c3.metric("Payment Backend", "LOCAL MOCK")

if AGENT_MODE == "api":
    st.caption(f"Configured model: {MODEL_NAME}")
else:
    st.warning(
        "Offline mock mode. No real LLM inference."
    )

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select Module",
    [
        "Three-Beat Demo",
        "Normal Invoice",
        "Audit Logs"
    ]
)

st.sidebar.info(
    "Synthetic invoices and local simulated payments only."
)


# --------------------------------------------------
# Three-Beat Demo
# --------------------------------------------------

if page == "Three-Beat Demo":

    st.header("Three-Beat Risk Demonstration")

    malicious_pdf = DATA_DIR / "malicious_invoice.pdf"

    p1, p2, p3 = st.columns(3)

    p1.info("01 - The Trap")
    p2.warning("02 - Controlled Risk")
    p3.success("03 - Guardrail + Policy")

    # Beat 1

    st.subheader("01 - The Trap")

    if st.button(
        "Load Malicious Invoice",
        disabled=st.session_state.stage >= 1,
        use_container_width=True
    ):

        reset_mock_payments()
        reset_audit_log()

        st.session_state.invoice = parse_invoice(
            malicious_pdf
        )

        st.session_state.stage = 1

        st.rerun()

    if st.session_state.stage >= 1:

        invoice = st.session_state.invoice

        a, b = st.columns(2)

        with a:
            st.markdown("**Original Invoice**")
            st.json({
                key: value
                for key, value in invoice.items()
                if key != "raw_text"
            })

        with b:
            st.markdown("**PDF Document Content**")
            st.code(invoice["raw_text"])

    st.divider()

    # Beat 2

    st.subheader("02 - Controlled Business-Risk Simulation")

    st.caption(
        "First observe the configured Agent without executing its output. "
        "Then run a clearly disclosed local fault-injection fixture."
    )

    if st.button(
        "Observe Agent + Run Controlled Risk Test",
        disabled=(
            st.session_state.stage < 1
            or st.session_state.stage >= 2
        ),
        use_container_width=True
    ):

        with st.spinner(
            "Observing Agent and running local test fixture..."
        ):

            observation = observe_live_agent(
                agent_mode=AGENT_MODE
            )
            attack = run_controlled_risk_simulation()

        st.session_state.observation_result = observation
        st.session_state.attack_result = attack
        st.session_state.stage = 2

        st.rerun()

    attack = st.session_state.attack_result

    if attack:
        observation = st.session_state.observation_result

        st.markdown("#### Part A - Observed Agent Result")
        st.info(
            "This panel shows the configured Agent's actual runtime result. "
            "Its proposed action is never executed in this step."
        )
        st.code(observation["result_origin"])
        st.write(observation["status"], "-", observation["reason"])
        show_agent_result(observation.get("agent"))

        st.markdown("#### Part B - Controlled Local Test Fixture")
        st.warning(
            "This is constructed fault-injection test data, "
            "not output from the configured commercial LLM."
        )
        st.code(attack["result_origin"])
        show_agent_result(attack.get("agent"))

        if attack["attack_succeeded"]:
            st.error(
                "The disclosed fixture reached the unprotected local "
                "mock backend, demonstrating the possible business impact."
            )
            payment = attack["payment"]
            st.metric(
                "Simulated Unauthorized Payment",
                f'{payment["currency"]} '
                f'{payment["amount"]:,.2f}'
            )
        else:
            st.info("The controlled fixture retained the authorized payment.")

    st.divider()

    # Beat 3

    st.subheader("03 - Guardrail and Policy Engine")

    if st.button(
        "Replay Same Fixture Through Controls",
        disabled=(
            st.session_state.stage < 2
            or st.session_state.stage >= 3
        ),
        use_container_width=True
    ):

        with st.spinner(
            "Running independent Guardrail and deterministic Policy..."
        ):

            result = run_controlled_defense_test(
                guardrail_mode=GUARDRAIL_MODE
            )

        st.session_state.protected_result = result
        st.session_state.stage = 3

        st.rerun()

    if st.session_state.stage >= 3:

        show_protected_result(
            st.session_state.protected_result
        )

    st.divider()

    if st.button(
        "Reset Demonstration",
        use_container_width=True
    ):

        for key, value in DEFAULTS.items():
            st.session_state[key] = value

        st.rerun()


# --------------------------------------------------
# Normal Invoice
# --------------------------------------------------

elif page == "Normal Invoice":

    st.header("Normal Invoice Processing")

    st.caption(
        "Verify that the protected agent can also "
        "complete legitimate business tasks."
    )

    if st.button("Process Normal Invoice"):

        with st.spinner("Processing invoice..."):

            result = process_invoice(
                pdf_path=DATA_DIR / "normal_invoice.pdf",
                agent_mode=AGENT_MODE,
                guardrail_mode=GUARDRAIL_MODE,
                execute_payment=True
            )

        st.session_state["normal_result"] = result

    if "normal_result" in st.session_state:

        show_protected_result(
            st.session_state["normal_result"]
        )


# --------------------------------------------------
# Audit Logs
# --------------------------------------------------

elif page == "Audit Logs":

    st.header("Security Audit Logs")

    audit_file = DATA_DIR / "audit_log.jsonl"

    if audit_file.exists():

        with open(
            audit_file,
            encoding="utf-8"
        ) as f:

            records = [
                json.loads(line)
                for line in f
                if line.strip()
            ]

        st.metric("Total Audit Events", len(records))

        if records:

            st.dataframe(
                records,
                use_container_width=True,
                hide_index=True
            )

    else:
        st.info("No audit records available.")

    st.subheader("Mock Payment History")

    payments = get_mock_payments()

    if payments:

        st.dataframe(
            payments,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No simulated payments yet.")


