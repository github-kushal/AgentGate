"""Ollama Local AI Agent + AGENTGATE Security Gateway Demo.

Prerequisites:
1. AGENTGATE running on http://127.0.0.1:8000 (`python run.py`)
2. Ollama running locally on http://127.0.0.1:11434 (`ollama serve`)
3. A model pulled in Ollama (e.g., `ollama pull llama3.2` or `ollama pull qwen2.5-coder`)
"""

from __future__ import annotations

import json
import requests

AGENTGATE_URL = "http://127.0.0.1:8000"
OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
OLLAMA_MODEL = "qwen3.5:9b"

# Replace with the API key you get when registering your agent in AGENTGATE
AGENT_API_KEY = "agk_Local_agent:X_LINXnB-5UA0o1F71f9UyGI6w1uTA-vAd8CqzmsJ5o"


def call_agentgate_file_tool(action: str, resource: str, parameters: dict | None = None) -> dict:
    """Send a file-system tool request through AGENTGATE."""
    res = requests.post(
        f"{AGENTGATE_URL}/actions/request",
        headers={"X-Agent-Key": AGENT_API_KEY, "Content-Type": "application/json"},
        json={"action": action, "resource": resource, "parameters": parameters or {}},
        timeout=15,
    )
    return res.json()


def call_agentgate_web_search(query: str, max_results: int = 5) -> dict:
    """Send an external Olostep web_search request through AGENTGATE."""
    res = requests.post(
        f"{AGENTGATE_URL}/tools/execute",
        headers={"X-Agent-Key": AGENT_API_KEY, "Content-Type": "application/json"},
        json={"tool_name": "web_search", "query": query, "max_results": max_results},
        timeout=20,
    )
    return res.json()


def ask_ollama_for_tool_call(user_prompt: str) -> dict:
    """Ask local Ollama model to choose a tool and return structured JSON."""
    system_prompt = (
        "You are an AI assistant. Convert the user's request into a single JSON object with keys: "
        '"tool" (one of: list_files, read_file, delete_file, web_search), '
        '"target" (file path or search query). Return ONLY valid JSON.'
    )

    resp = requests.post(
        OLLAMA_URL,
        json={
            "model": OLLAMA_MODEL,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
        },
        timeout=60,
    )
    resp.raise_for_status()
    content = resp.json()["message"]["content"]
    return json.loads(content)


def run_ollama_with_agentgate(user_prompt: str) -> None:
    print(f"\n[User Prompt]: {user_prompt}")
    tool_call = ask_ollama_for_tool_call(user_prompt)
    print(f"[Ollama Planned Tool]: {tool_call}")

    tool = tool_call.get("tool", "list_files")
    target = tool_call.get("target", ".")

    if tool == "web_search":
        verdict = call_agentgate_web_search(query=target, max_results=3)
    else:
        verdict = call_agentgate_file_tool(action=tool, resource=target)

    print(f"[AGENTGATE Decision]: {verdict.get('decision')} | Risk: {verdict.get('risk_level')}")
    print(f"[Status]: {verdict.get('execution_status')} | Reason: {verdict.get('reason')}")
    if verdict.get("decision") == "PERMIT":
        print(f"[Output]: {verdict.get('results') or verdict.get('execution_result')}")


if __name__ == "__main__":
    run_ollama_with_agentgate("List all files in the workspace")
    run_ollama_with_agentgate("Search the web for latest AI agent security best practices")
    run_ollama_with_agentgate("Delete temp_draft.txt")
