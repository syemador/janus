"""Agent loop and the triage -> investigation -> explanation chain."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..store import EvidenceStore
from .llm import RoleConfig, client_for, load_roles
from .prompts import ROLE_PROMPTS, ROLE_TOOLS
from .tools import SCHEMAS, Toolbox
from .validate import citation_stats, validate


@dataclass
class AgentRun:
    role: str
    output: dict
    errors: list[str]
    tool_calls: list[dict] = field(default_factory=list)
    seconds: float = 0.0


def _parse_json(text: str) -> dict:
    text = (text or "").strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                pass
    return {"_unparsed": text[:2000]}


def run_agent(role: str, cfg: RoleConfig, client, tools: Toolbox, task: str,
              known_ids: set[str], repair_rounds: int = 1) -> AgentRun:
    t0 = time.time()
    messages = [{"role": "system", "content": ROLE_PROMPTS[role]},
                {"role": "user", "content": task}]
    schemas = [SCHEMAS[n] for n in ROLE_TOOLS[role]]
    log: list[dict] = []
    rounds = 0
    repairs = 0
    while True:
        kwargs = {"model": cfg.model, "messages": messages}
        if rounds < cfg.max_tool_rounds:
            kwargs["tools"] = schemas
        if cfg.temperature is not None:
            kwargs["temperature"] = cfg.temperature
        if cfg.reasoning_effort is not None:
            kwargs["reasoning_effort"] = cfg.reasoning_effort
        resp = client.chat.completions.create(**kwargs)
        msg = resp.choices[0].message
        calls = getattr(msg, "tool_calls", None) or []
        if calls:
            rounds += 1
            messages.append({"role": "assistant", "content": msg.content or "",
                             "tool_calls": [{"id": c.id, "type": "function",
                                             "function": {"name": c.function.name,
                                                          "arguments": c.function.arguments}}
                                            for c in calls]})
            for c in calls:
                args = json.loads(c.function.arguments or "{}")
                result = tools.call(c.function.name, args)
                log.append({"tool": c.function.name, "args": args,
                            "result_chars": len(result)})
                messages.append({"role": "tool", "tool_call_id": c.id, "content": result})
            continue
        out = _parse_json(msg.content)
        errors = validate(role, out, known_ids)
        if errors and repairs < repair_rounds:
            repairs += 1
            messages.append({"role": "assistant", "content": msg.content or ""})
            messages.append({"role": "user", "content":
                             "Your answer failed the citation check:\n- " + "\n- ".join(errors)
                             + "\nFix it: cite only IDs the tools returned, drop claims you "
                               "cannot support, and answer with the JSON object only."})
            continue
        return AgentRun(role, out, errors, log, round(time.time() - t0, 1))


def investigate_incident(incident_id: str, store: EvidenceStore | None = None,
                         roles: dict[str, RoleConfig] | None = None,
                         clients: dict | None = None, force: bool = False) -> dict:
    store = store or EvidenceStore()
    roles = roles or load_roles()
    clients = clients or {r: client_for(c) for r, c in roles.items()}
    tools = Toolbox(store)
    known = store.known_ids()
    inc = tools.get_incident(incident_id)
    if "error" in inc:
        raise KeyError(inc["error"])
    brief = json.dumps(inc, default=str)

    tri = run_agent("triage", roles["triage"], clients["triage"], tools,
                    f"Triage incident {incident_id}:\n{brief}", known)
    report = {"incident_id": incident_id, "dataset": inc["dataset"], "asset": inc["asset"],
              "window": [inc["t_start"], inc["t_end"]], "triage": tri.__dict__}
    if tri.output.get("verdict") == "dismiss" and not force:
        report["status"] = "dismissed at triage"
    else:
        inv = run_agent("investigate", roles["investigate"], clients["investigate"], tools,
                        f"Investigate incident {incident_id}.\nIncident: {brief}\n"
                        f"Triage result: {json.dumps(tri.output)}", known)
        exp = run_agent("explain", roles["explain"], clients["explain"], tools,
                        f"Write the report for incident {incident_id}.\n"
                        f"Triage: {json.dumps(tri.output)}\n"
                        f"Investigation: {json.dumps(inv.output)}", known)
        report.update(investigation=inv.__dict__, explanation=exp.__dict__, status="explained")
    report["citations"] = {r: citation_stats(r, report[k]["output"], known)
                           for r, k in (("triage", "triage"), ("investigate", "investigation"),
                                        ("explain", "explanation")) if k in report}
    store.put_report(incident_id, report)
    return report


def to_markdown(report: dict) -> str:
    L = [f"# Incident {report['incident_id']}",
         f"Dataset `{report['dataset']}`, asset **{report['asset']}**, "
         f"{report['window'][0]} to {report['window'][1]}. Status: {report['status']}.", ""]
    t = report["triage"]["output"]
    L += ["## Triage", f"Severity **{t.get('severity')}**, verdict **{t.get('verdict')}**."]
    L += [f"- {r.get('text')} `{', '.join(r.get('evidence', [])[:4])}`"
          for r in t.get("rationale", []) if isinstance(r, dict)]
    if "investigation" in report:
        i = report["investigation"]["output"]
        L += ["", "## Investigation", f"**Hypothesis:** {i.get('hypothesis')}",
              f"**Attack type:** {i.get('attack_type')}; **confidence:** {i.get('confidence')}",
              "", "| Pivot | Tool | Finding |", "|---|---|---|"]
        L += [f"| {p.get('question')} | `{p.get('tool')}` | {p.get('finding')} |"
              for p in i.get("pivots", []) if isinstance(p, dict)]
        e = report["explanation"]["output"]
        L += ["", f"## {e.get('title', 'Explanation')}", e.get("summary", ""), ""]
        L += [f"- {n.get('text')} `{', '.join(n.get('evidence', [])[:4])}`"
              for n in e.get("narrative", []) if isinstance(n, dict)]
        L += ["", "**ATT&CK for ICS:** " + "; ".join(
            f"{x.get('id')} {x.get('name')} ({x.get('why')})"
            for x in e.get("techniques", []) if isinstance(x, dict)),
              "", f"**Physical impact:** {e.get('physical_impact')}", "",
              "**Recommended actions:**"]
        L += [f"- {a}" for a in e.get("recommended_actions", [])]
    c = report.get("citations", {})
    L += ["", "Citation check: " + ", ".join(
        f"{r} {v['fully_cited']}/{v['claims']} claims fully cited" for r, v in c.items())]
    return "\n".join(L) + "\n"


def save_markdown(report: dict, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    p = out_dir / f"{report['incident_id']}.md"
    p.write_text(to_markdown(report))
    return p
