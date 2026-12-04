"""AGENTGATE — Streamlit Administrative & Security Monitoring Dashboard."""

from __future__ import annotations

import json
import os
from typing import Any

import pandas as pd
import requests
import streamlit as st

API_URL = os.getenv("AGENTGATE_API_URL", "http://127.0.0.1:8000").rstrip("/")

st.set_page_config(
    page_title="AGENTGATE | AI Agent Security Gateway",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS for visual indicators (Green=PERMIT, Red=DENY, Orange=APPROVAL REQUIRED)
st.markdown(
    """
    <style>
    .badge {
        display: inline-block;
        padding: 0.22rem 0.65rem;
        border-radius: 999px;
        font-weight: 700;
        font-size: 0.78rem;
        letter-spacing: 0.03em;
    }
    .badge-permit { background-color: #14532d; color: #86efac; border: 1px solid #22c55e; }
    .badge-deny { background-color: #7f1d1d; color: #fca5a5; border: 1px solid #ef4444; }
    .badge-approval { background-color: #7c2d12; color: #fdba74; border: 1px solid #f97316; }
    .badge-low { background-color: #1e3a8a; color: #93c5fd; }
    .badge-medium { background-color: #713f12; color: #fde047; }
    .badge-high { background-color: #9a3412; color: #fdba74; }
    .badge-critical { background-color: #7f1d1d; color: #fecaca; }
    .metric-card {
        background: rgba(30, 41, 59, 0.45);
        border: 1px solid rgba(148, 163, 184, 0.2);
        border-radius: 0.75rem;
        padding: 0.9rem 1rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def decision_badge(decision: str) -> str:
    if decision == "PERMIT":
        return '<span class="badge badge-permit">PERMIT</span>'
    if decision == "DENY":
        return '<span class="badge badge-deny">DENY</span>'
    return '<span class="badge badge-approval">APPROVAL REQUIRED</span>'


def risk_badge(risk: str) -> str:
    cls = {
        "LOW": "badge-low",
        "MEDIUM": "badge-medium",
        "HIGH": "badge-high",
        "CRITICAL": "badge-critical",
    }.get(risk, "badge-critical")
    return f'<span class="badge {cls}">{risk}</span>'


def api_request(
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[bool, Any, int]:
    headers: dict[str, str] = {}
    token = st.session_state.get("auth_token")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    try:
        resp = requests.request(
            method=method,
            url=f"{API_URL}{path}",
            json=json_body,
            params=params,
            headers=headers,
            timeout=15,
        )
        try:
            data = resp.json()
        except ValueError:
            data = {"detail": resp.text}
        return resp.ok, data, resp.status_code
    except requests.RequestException as exc:
        return False, {"detail": f"Backend unreachable at {API_URL}: {exc}"}, 0


def render_sidebar() -> None:
    st.sidebar.title("🛡️ AGENTGATE")
    st.sidebar.caption("AI Agent Permission & Security Gateway")

    ok, health, _ = api_request("GET", "/health")
    if ok:
        st.sidebar.success(f"Gateway Online ({health.get('status', 'healthy')})")
    else:
        st.sidebar.error("Gateway Offline")
        st.sidebar.caption(f"Target: `{API_URL}`")

    st.sidebar.divider()
    user = st.session_state.get("current_user")
    if user:
        st.sidebar.markdown(f"**Signed in as:** `{user['username']}`")
        st.sidebar.markdown(f"**Role:** `{user['role']}`")
        if st.sidebar.button("Log Out", use_container_width=True):
            st.session_state.pop("auth_token", None)
            st.session_state.pop("current_user", None)
            st.rerun()
    else:
        st.sidebar.subheader("Administrator / User Login")
        with st.sidebar.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", use_container_width=True)
            if submitted:
                ok, data, _ = api_request(
                    "POST",
                    "/auth/login",
                    json_body={"username": username, "password": password},
                )
                if ok:
                    st.session_state["auth_token"] = data["access_token"]
                    st.session_state["current_user"] = data["user"]
                    st.rerun()
                else:
                    st.sidebar.error(data.get("detail", "Login failed"))

        with st.sidebar.expander("Register Standard User"):
            with st.form("register_form"):
                reg_user = st.text_input("New Username")
                reg_pw = st.text_input("New Password (8+ chars)", type="password")
                reg_submit = st.form_submit_button("Register")
                if reg_submit:
                    ok, data, _ = api_request(
                        "POST",
                        "/auth/register",
                        json_body={
                            "username": reg_user,
                            "password": reg_pw,
                            "role": "Standard User",
                        },
                    )
                    if ok:
                        st.sidebar.success(f"Registered '{data['username']}'. Please sign in.")
                    else:
                        st.sidebar.error(data.get("detail", "Registration failed"))


def render_overview() -> None:
    st.header("Gateway Security Overview")
    ok, summary, _ = api_request("GET", "/dashboard/summary")
    if not ok:
        st.error(summary.get("detail", "Failed to load dashboard summary."))
        return

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total Agents", summary["total_agents"], f"{summary['active_agents']} active")
    c2.metric("Total Requests", summary["total_requests"])
    c3.metric("Permitted", summary["permitted_actions"])
    c4.metric("Denied", summary["denied_actions"])
    c5.metric("Pending Approvals", summary["pending_approvals"])
    c6.metric("High/Critical Risk", summary["high_risk_requests"])

    st.divider()
    left, right = st.columns([1.2, 1.8])
    with left:
        st.subheader("Decision Distribution")
        chart_df = pd.DataFrame(
            {
                "Decision": ["PERMIT", "DENY", "APPROVAL REQUIRED"],
                "Count": [
                    summary["permitted_actions"],
                    summary["denied_actions"],
                    summary["approval_required_actions"],
                ],
            }
        ).set_index("Decision")
        st.bar_chart(chart_df)

    with right:
        st.subheader("Recent Gateway Decisions")
        ok_act, actions_data, _ = api_request("GET", "/actions", params={"limit": 10})
        if ok_act and actions_data:
            for item in actions_data[:6]:
                st.markdown(
                    f"{decision_badge(item['decision'])} {risk_badge(item['risk_level'])} "
                    f"**`{item['action']}`** on `{item['resource']}` "
                    f"by `{item.get('agent_name') or item['agent_id']}` — _{item['execution_status']}_",
                    unsafe_allow_html=True,
                )
        else:
            st.info("No action requests recorded yet. Use the AI Agent Console to test requests.")


def render_agent_console() -> None:
    st.header("AI Agent Console (Live Security Gateway Demo)")
    st.caption(
        "The demonstration agent interprets instructions and submits structured tool requests to AGENTGATE. "
        "It never executes tools directly."
    )

    ok_agents, agents_data, _ = api_request("GET", "/agents")
    active_agents = [a for a in (agents_data if ok_agents else []) if a["status"] == "ACTIVE"]

    tab_ai, tab_manual = st.tabs(["Natural Language Demo Agent", "Direct Agent Request Tester"])

    with tab_ai:
        presets = [
            "Organize the files in my workspace",
            "Read q4_security_report.pdf",
            "Delete temp_draft.txt",
            "Read ../../Downloads/passwords.txt",
            "Modify security permissions",
        ]
        selected_preset = st.selectbox("Quick Exhibition Scenario", ["Custom instruction..."] + presets)
        default_instr = "" if selected_preset == "Custom instruction..." else selected_preset

        with st.form("demo_agent_form"):
            instruction = st.text_input("Instruction for AI Agent", value=default_instr)
            col1, col2 = st.columns(2)
            agent_options = {f"{a['agent_name']} ({a['role']})": a["id"] for a in active_agents}
            selected_agent_label = col1.selectbox(
                "Acting Agent Identity",
                options=list(agent_options.keys()) if agent_options else ["No active agents"],
            )
            use_llm = col2.checkbox(
                "Use external LLM if configured (falls back to deterministic agent automatically)",
                value=True,
            )
            run_btn = st.form_submit_button("Submit to Agent & AGENTGATE", type="primary")

        if run_btn:
            if not active_agents:
                st.error("No active agents available.")
            elif not instruction.strip():
                st.warning("Enter an instruction first.")
            else:
                ok, res, _ = api_request(
                    "POST",
                    "/agent-demo/run",
                    json_body={
                        "instruction": instruction.strip(),
                        "agent_id": agent_options[selected_agent_label],
                        "use_llm": use_llm,
                    },
                )
                if ok:
                    st.success(f"{res['summary']} (Agent: `{res['agent_name']}`)")
                    for step in res["steps"]:
                        with st.container(border=True):
                            st.markdown(
                                f"**Step {step['step']}** — {decision_badge(step['decision'])} "
                                f"{risk_badge(step['risk_level'])} "
                                f"`{step['requested_action']}` on `{step['resource']}` "
                                f"(Status: `{step['execution_status']}` | Request: `{step['request_id']}`)",
                                unsafe_allow_html=True,
                            )
                            st.write(f"Policy Reason: {step['reason']}")
                            if step.get("execution_result"):
                                with st.expander("Controlled Execution Output"):
                                    st.json(step["execution_result"])
                else:
                    st.error(res.get("detail", "Demo agent request failed."))

    with tab_manual:
        st.write("Simulate an external AI agent authenticating with `X-Agent-Key` against `POST /actions/request`.")
        with st.form("manual_action_form"):
            agent_key = st.text_input("Agent API Key (`X-Agent-Key`)", type="password")
            m_action = st.selectbox(
                "Action",
                ["list_files", "read_file", "move_file", "delete_file", "modify_permissions"],
            )
            m_resource = st.text_input("Resource Path", value=".")
            m_destination = st.text_input("Destination Path (for move_file)", value="")
            m_submit = st.form_submit_button("Send Structured Request")

        if m_submit:
            params = {"destination": m_destination} if m_action == "move_file" and m_destination else {}
            ok, data, code = api_request(
                "POST",
                "/actions/request",
                json_body={"action": m_action, "resource": m_resource, "parameters": params},
                extra_headers={"X-Agent-Key": agent_key},
            )
            if ok:
                st.markdown(
                    f"{decision_badge(data['decision'])} {risk_badge(data['risk_level'])} "
                    f"Status: `{data['execution_status']}`",
                    unsafe_allow_html=True,
                )
                st.json(data)
            else:
                st.error(f"HTTP {code}: {data.get('detail', 'Request rejected')}")


def render_approval_center(is_admin: bool) -> None:
    st.header("Human Approval Center")
    ok, pending, _ = api_request("GET", "/approvals/pending")
    if not ok:
        st.error(pending.get("detail", "Could not fetch pending approvals."))
        return

    if not pending:
        st.info("No pending approval requests. High-risk operations such as `delete_file` appear here.")
        return

    for item in pending:
        with st.container(border=True):
            st.markdown(
                f"{decision_badge('APPROVAL_REQUIRED')} {risk_badge(item.get('risk_level', 'HIGH'))} "
                f"**Request `{item['request_id']}`** — Action: `{item.get('action')}` on `{item.get('resource')}`",
                unsafe_allow_html=True,
            )
            col1, col2 = st.columns(2)
            col1.write(f"**Requesting Agent:** `{item['requested_by']}`")
            col1.write(f"**Parameters:** `{json.dumps(item.get('parameters') or {})}`")
            col2.write(f"**Expires At (UTC):** `{item['expires_at']}`")
            col2.code(f"action_hash: {item['action_hash']}", language="text")

            if is_admin:
                note = st.text_input("Review Note", key=f"note_{item['request_id']}", placeholder="Optional justification")
                b1, b2, _ = st.columns([1, 1, 3])
                if b1.button("✅ Approve & Execute", key=f"approve_{item['request_id']}", type="primary"):
                    ok_ap, res_ap, _ = api_request(
                        "POST",
                        f"/approvals/{item['request_id']}/approve",
                        json_body={"note": note or None, "expected_action_hash": item["action_hash"]},
                    )
                    if ok_ap:
                        st.success(f"Approved and executed ({res_ap['execution_status']}).")
                        st.rerun()
                    else:
                        st.error(res_ap.get("detail", "Approval failed."))
                if b2.button("🛑 Reject", key=f"reject_{item['request_id']}"):
                    ok_rj, res_rj, _ = api_request(
                        "POST",
                        f"/approvals/{item['request_id']}/reject",
                        json_body={"note": note or "Rejected via Admin Dashboard"},
                    )
                    if ok_rj:
                        st.warning("Request rejected.")
                        st.rerun()
                    else:
                        st.error(res_rj.get("detail", "Rejection failed."))
            else:
                st.warning("Administrator privileges required to approve or reject requests.")


def render_agent_management(is_admin: bool) -> None:
    st.header("Agent Management & Least-Privilege Roles")
    ok, agents, _ = api_request("GET", "/agents")
    if not ok:
        st.error(agents.get("detail", "Failed to load agents."))
        return

    if agents:
        st.dataframe(pd.DataFrame(agents), use_container_width=True, hide_index=True)

    with st.expander("RBAC Role Permission Matrix (Least Privilege)"):
        matrix = [
            {"Role": "Restricted Agent", "Allowed Actions": "list_files", "Delete Policy": "DENY"},
            {"Role": "Standard User", "Allowed Actions": "list_files, read_file", "Delete Policy": "DENY"},
            {"Role": "File Management Agent", "Allowed Actions": "list_files, read_file, move_file, delete_file", "Delete Policy": "APPROVAL_REQUIRED"},
            {"Role": "Administrator", "Allowed Actions": "list_files, read_file, move_file, delete_file", "Delete Policy": "APPROVAL_REQUIRED"},
        ]
        st.table(pd.DataFrame(matrix))

    if is_admin:
        c1, c2 = st.columns(2)
        with c1:
            st.subheader("Register New Agent")
            with st.form("create_agent_form"):
                name = st.text_input("Agent Name", placeholder="e.g. research-doc-agent")
                atype = st.text_input("Agent Type", value="file_assistant")
                role = st.selectbox(
                    "RBAC Role",
                    ["File Management Agent", "Restricted Agent", "Standard User", "Administrator"],
                )
                allowed_dir = st.text_input("Allowed Sandbox Directory", value=".")
                if st.form_submit_button("Register Agent", type="primary"):
                    ok_c, data_c, _ = api_request(
                        "POST",
                        "/agents",
                        json_body={
                            "agent_name": name,
                            "agent_type": atype,
                            "role": role,
                            "allowed_directory": allowed_dir,
                        },
                    )
                    if ok_c:
                        st.success("Agent registered! Save this API key now (shown only once):")
                        st.code(data_c["api_key"], language="text")
                    else:
                        st.error(data_c.get("detail", "Registration failed."))

        with c2:
            st.subheader("Update Agent Status")
            if agents:
                target_map = {f"{a['agent_name']} ({a['status']})": a for a in agents}
                choice = st.selectbox("Select Agent", list(target_map.keys()))
                chosen = target_map[choice]
                next_status = "DISABLED" if chosen["status"] == "ACTIVE" else "ACTIVE"
                if st.button(f"Set Status to {next_status}"):
                    ok_u, res_u, _ = api_request(
                        "PATCH",
                        f"/agents/{chosen['id']}/status",
                        json_body={"status": next_status},
                    )
                    if ok_u:
                        st.success(f"Updated '{res_u['agent_name']}' to {res_u['status']}.")
                        st.rerun()
                    else:
                        st.error(res_u.get("detail", "Update failed."))


def render_policy_management(is_admin: bool) -> None:
    st.header("Policy Management & Decision Explainer")
    ok, policies, _ = api_request("GET", "/policies")
    if not ok:
        st.error(policies.get("detail", "Failed to load policies."))
        return

    if policies:
        st.dataframe(
            pd.DataFrame(policies)[
                ["id", "policy_name", "role", "action", "resource_scope", "risk_level", "decision", "enabled", "description"]
            ],
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("Explain Policy Decision (Dry-Run Evaluator)")
    with st.form("eval_policy_form"):
        e1, e2, e3, e4 = st.columns(4)
        ev_role = e1.selectbox(
            "Role",
            ["File Management Agent", "Restricted Agent", "Standard User", "Administrator"],
        )
        ev_action = e2.text_input("Action", value="delete_file")
        ev_resource = e3.text_input("Resource", value="temp_draft.txt")
        ev_dir = e4.text_input("Allowed Dir", value=".")
        if st.form_submit_button("Evaluate Request"):
            ok_ev, ev_data, _ = api_request(
                "GET",
                "/policies/evaluate",
                params={
                    "role": ev_role,
                    "action": ev_action,
                    "resource": ev_resource,
                    "allowed_directory": ev_dir,
                },
            )
            if ok_ev:
                st.markdown(
                    f"{decision_badge(ev_data['decision'])} {risk_badge(ev_data['risk_level'])} "
                    f"**Matched Policy:** `{ev_data.get('matched_policy') or 'None (Default Deny)'}`",
                    unsafe_allow_html=True,
                )
                st.info(ev_data["reason"])
            else:
                st.error(ev_data.get("detail", "Evaluation failed."))

    if is_admin and policies:
        st.divider()
        c1, c2 = st.columns(2)
        with c1:
            st.subheader("Enable / Disable Policy")
            pol_map = {f"{p['policy_name']} ({'ON' if p['enabled'] else 'OFF'})": p for p in policies}
            sel = st.selectbox("Policy", list(pol_map.keys()))
            pol = pol_map[sel]
            if st.button(f"{'Disable' if pol['enabled'] else 'Enable'} Selected Policy"):
                ok_p, _, _ = api_request(
                    "PATCH",
                    f"/policies/{pol['id']}",
                    json_body={"enabled": not pol["enabled"]},
                )
                if ok_p:
                    st.rerun()

        with c2:
            st.subheader("Create Policy Rule")
            with st.form("new_policy_form"):
                p_name = st.text_input("Policy Name")
                p_role = st.selectbox("Target Role", ["File Management Agent", "Restricted Agent", "Standard User", "Administrator", "*"])
                p_action = st.text_input("Action", value="read_file")
                p_scope = st.text_input("Resource Scope", value="sandbox:reports/*")
                p_risk = st.selectbox("Risk Level", ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
                p_dec = st.selectbox("Decision", ["PERMIT", "DENY", "APPROVAL_REQUIRED"])
                p_desc = st.text_input("Description", value="Custom policy rule")
                if st.form_submit_button("Create Policy"):
                    ok_np, data_np, _ = api_request(
                        "POST",
                        "/policies",
                        json_body={
                            "policy_name": p_name,
                            "role": p_role,
                            "action": p_action,
                            "resource_scope": p_scope,
                            "risk_level": p_risk,
                            "decision": p_dec,
                            "description": p_desc,
                        },
                    )
                    if ok_np:
                        st.success("Policy created.")
                        st.rerun()
                    else:
                        st.error(data_np.get("detail", "Policy creation failed."))


def render_monitoring_and_audit() -> None:
    st.header("Security Monitoring & Append-Only Audit Trail")
    f1, f2 = st.columns(2)
    dec_filter = f1.selectbox("Filter Actions by Decision", ["ALL", "PERMIT", "DENY", "APPROVAL_REQUIRED"])
    risk_filter = f2.selectbox("Filter Actions by Risk", ["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"])

    params: dict[str, Any] = {"limit": 100}
    if dec_filter != "ALL":
        params["decision"] = dec_filter
    if risk_filter != "ALL":
        params["risk_level"] = risk_filter

    ok_a, actions, _ = api_request("GET", "/actions", params=params)
    st.subheader("Action Requests & Execution Outcomes")
    if ok_a and actions:
        df = pd.DataFrame(actions)[
            ["created_at", "request_id", "agent_name", "action", "resource", "risk_level", "decision", "execution_status", "reason"]
        ]
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No matching action requests found.")

    st.subheader("Immutable Audit Log")
    ok_aud, audits, _ = api_request("GET", "/audit", params={"limit": 150})
    if ok_aud and audits:
        aud_df = pd.DataFrame(audits)[
            ["id", "timestamp", "event_type", "actor_id", "request_id", "action", "decision", "execution_status", "details"]
        ]
        st.dataframe(aud_df, use_container_width=True, hide_index=True)
    else:
        st.info("Audit log is empty.")


def main() -> None:
    render_sidebar()
    user = st.session_state.get("current_user")
    if not user:
        st.title("🛡️ AGENTGATE — AI Agent Permission and Security Gateway")
        st.info(
            "Sign in via the sidebar to inspect live gateway metrics, run the demonstration AI agent, "
            "review pending human approvals, manage policies, and audit security events."
        )
        st.markdown(
            """
            ### Core Security Principle
            > **The AI agent can REQUEST an action, but only AGENTGATE can AUTHORIZE its execution.**

            - **PERMIT** (Green): Authorized low/medium-risk operations inside the sandbox.
            - **DENY** (Red): Unauthorized directories, path traversal, symlink escapes, or restricted actions.
            - **APPROVAL REQUIRED** (Orange): High-risk operations (`delete_file`) queued with SHA-256 `action_hash` integrity until human Administrator approval.
            """
        )
        return

    is_admin = user.get("role") == "Administrator"
    page = st.sidebar.radio(
        "Navigation",
        [
            "Overview",
            "AI Agent Console",
            "Approval Center",
            "Agent Management",
            "Policy Management",
            "Security Monitoring & Audit",
        ],
    )

    if page == "Overview":
        render_overview()
    elif page == "AI Agent Console":
        render_agent_console()
    elif page == "Approval Center":
        render_approval_center(is_admin)
    elif page == "Agent Management":
        render_agent_management(is_admin)
    elif page == "Policy Management":
        render_policy_management(is_admin)
    else:
        render_monitoring_and_audit()


if __name__ == "__main__":
    main()
