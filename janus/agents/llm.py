"""Model routing: one OpenAI-compatible client per agent role.

config.yaml names, per role, a base URL, a model and the environment variable that holds
the key. The OpenAI API and local servers on the DGX Spark machines (vLLM, Ollama and
llama.cpp all expose the OpenAI chat API) are configured the same way.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml

CONFIG = Path(__file__).resolve().parents[2] / "config.yaml"


@dataclass
class RoleConfig:
    model: str
    base_url: str | None = None
    api_key_env: str = "OPENAI_API_KEY"
    temperature: float | None = None  # many reasoning models accept only the default
    # Some OpenAI reasoning models accept function tools on /v1/chat/completions only with
    # reasoning_effort "none". Left unset, the parameter is not sent (local servers need that).
    reasoning_effort: str | None = None
    max_tool_rounds: int = 8


def load_roles(path: Path = CONFIG) -> dict[str, RoleConfig]:
    cfg = yaml.safe_load(path.read_text())
    return {role: RoleConfig(**spec) for role, spec in cfg["agents"].items()}


def client_for(role: RoleConfig):
    from openai import OpenAI

    key = os.environ.get(role.api_key_env) or "not-needed-for-local"
    return OpenAI(base_url=role.base_url, api_key=key)
