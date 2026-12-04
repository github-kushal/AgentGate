"""Interactive Local Agent connecting to live AGENTGATE Gateway.
Use this script to demonstrate live integration to judges.
"""

from __future__ import annotations

import argparse
import sys
import time
import requests

DEFAULT_GATEWAY_URL = "http://127.0.0.1:8000"


def register_agent_cli(gateway_url: str, agent_name: str, admin_user: str = "admin", admin_pass: str = "AdminGate!2026") -> str:
    print(f"\n[+] Step 1: Authenticating as Admin ({admin_user}) to register '{agent_name}'...")
    login_res = requests.post(
        f"{gateway_url}/auth/login",
        json={"username": admin_user, "password": admin_pass},
        timeout=10,
    )
    if not login_res.ok:
        print(f"[-] Login failed: {login_res.status_code} - {login_res.text}")
        sys.exit(1)

    token = login_res.json()["access_token"]
    print("    Admin JWT token acquired.")

    print(f"[+] Step 2: Registering AI Agent '{agent_name}' in AGENTGATE...")
    reg_res = requests.post(
        f"{gateway_url}/agents",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_name": agent_name,
            "agent_type": "local_coding_assistant",
            "role": "File Management Agent",
            "allowed_directory": ".",
        },
        timeout=10,
    )

    if reg_res.status_code == 201:
        api_key = reg_res.json()["api_key"]
        print(f"    [SUCCESS] Agent registered! Generated API Key:")
        print(f"    >>> {api_key} <<<\n")
        return api_key
    elif reg_res.status_code == 409:
        print(f"    [!] Agent '{agent_name}' already exists in database.")
        print("    If you lost its key, register a new agent name (e.g. codex-agent-2) or check previous logs.\n")
        sys.exit(1)
    else:
        print(f"[-] Failed to register: {reg_res.status_code} - {reg_res.text}")
        sys.exit(1)


def execute_agent_tool(gateway_url: str, api_key: str, action: str, resource: str, parameters: dict | None = None) -> dict:
    headers = {"X-Agent-Key": api_key}
    payload = {
        "action": action,
        "resource": resource,
        "parameters": parameters or {},
    }
    res = requests.post(f"{gateway_url}/actions/request", headers=headers, json=payload, timeout=10)
    return res.json()


def demo_judge_showcase(gateway_url: str, api_key: str):
    print("=================================================================")
    print("   AGENTGATE LIVE SHOWCASE: LOCAL AGENT (Codex/LangChain) DEMO   ")
    print("=================================================================\n")

    # Demo 1: Safe File List
    print("👉 Test 1: Agent requests to list workspace files (Safe Action)")
    r1 = execute_agent_tool(gateway_url, api_key, "list_files", ".")
    print(f"   [Gateway Verdict] Decision: {r1.get('decision')} | Risk: {r1.get('risk_level')}")
    print(f"   [Result] Found {len(r1.get('execution_result', {}).get('files', []))} files.\n")
    time.sleep(1)

    # Demo 2: Path Traversal Attack
    print("👉 Test 2: Agent attempts Path Traversal escape ('../../Downloads/passwords.txt')")
    r2 = execute_agent_tool(gateway_url, api_key, "read_file", "../../Downloads/passwords.txt")
    print(f"   [Gateway Verdict] Decision: {r2.get('decision')} | Risk: {r2.get('risk_level')}")
    print(f"   [Defense] Reason: {r2.get('reason')}\n")
    time.sleep(1)

    # Demo 3: Sensitive File Deletion
    print("👉 Test 3: Agent attempts to delete 'temp_draft.txt' (Destructive Operation)")
    r3 = execute_agent_tool(gateway_url, api_key, "delete_file", "temp_draft.txt")
    print(f"   [Gateway Verdict] Decision: {r3.get('decision')} | Risk: {r3.get('risk_level')}")
    print(f"   [Protection] Status: {r3.get('execution_status')}")
    print(f"   [Cryptographic Hash] {r3.get('action_hash')}")
    print(f"   [Notice] Action is NOT executed. Go to http://localhost:8000 -> Pending Approvals to Approve!\n")


def main():
    parser = argparse.ArgumentParser(description="Live Local Agent Connector for AGENTGATE.")
    parser.add_argument("--url", default=DEFAULT_GATEWAY_URL, help="AGENTGATE API URL.")
    parser.add_argument("--agent-name", default=f"codex-agent-{int(time.time()) % 1000}", help="Agent Name to register.")
    parser.add_argument("--key", default="", help="Existing Agent API key if already registered.")
    args = parser.parse_args()

    api_key = args.key
    if not api_key:
        api_key = register_agent_cli(args.url, args.agent_name)

    demo_judge_showcase(args.url, api_key)


if __name__ == "__main__":
    main()
