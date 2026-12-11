"""Agent evaluation on labeled attacks.

For every BATADAL test attack, take the highest-ranked incident overlapping the attack
window, run the three agents, and check (a) whether the investigation names an asset the
attack really touched and (b) how many claims cite existing evidence. Ground truth comes
from the data module, never from the evidence store the agents read.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .assets import ZONES, zones_of_targets
from .data import batadal as B
from .store import EvidenceStore

RESULTS = Path(__file__).resolve().parents[1] / "eval" / "results"


def _named_assets(inv: dict) -> set[str]:
    text = json.dumps({k: inv.get(k) for k in ("hypothesis", "affected_assets")})
    return set(re.findall(r"\b(T[1-7]|PU1[01]|PU[1-9]|V2)\b", text))


def evaluate(run_fn, store: EvidenceStore | None = None, split: str = "test") -> dict:
    store = store or EvidenceStore()
    incidents = store.list_incidents(f"batadal:{split}", limit=1000)
    rows = []
    for a in B.attacks(split):
        hits = [i for i in incidents
                if i["t_start"] <= a.t_end.isoformat() and i["t_end"] >= a.t_start.isoformat()]
        if not hits:
            rows.append({"attack_id": a.attack_id, "incident": None, "asset_hit": False})
            continue
        inc = max(hits, key=lambda i: i["score"])
        report = run_fn(inc["incident_id"])
        inv = report.get("investigation", {}).get("output", {})
        named = _named_assets(inv)
        truth = set(a.targets) | zones_of_targets(a.targets)
        for z in zones_of_targets(a.targets):
            truth |= set(ZONES[z]["actuators"])
        rows.append({"attack_id": a.attack_id, "incident": inc["incident_id"],
                     "status": report.get("status"), "named_assets": sorted(named),
                     "true_assets": sorted(truth), "asset_hit": bool(named & truth),
                     "citations": report.get("citations")})
    claims = sum(c["claims"] for r in rows if r.get("citations") for c in r["citations"].values())
    cited = sum(c["fully_cited"] for r in rows if r.get("citations")
                for c in r["citations"].values())
    summary = {"attacks": len(rows), "asset_hit_rate": sum(r["asset_hit"] for r in rows) / len(rows),
               "claims": claims, "fully_cited_rate": cited / claims if claims else None,
               "per_attack": rows}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"agents_{split}.json").write_text(json.dumps(summary, indent=2))
    return summary
