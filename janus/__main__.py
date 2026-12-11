"""Command line.

  python -m janus build                       fit detectors, fill the evidence store, write metrics
  python -m janus incidents [--dataset D]     list ranked incidents
  python -m janus investigate INCIDENT_ID     run triage, investigation and explanation
  python -m janus eval-agents                 run the agents on every BATADAL test attack
  python -m janus pcap BASELINE.pcap SUSPECT.pcap   Modbus/TCP detection on captures
  python -m janus demo                        write the live attack view to demo/janus_live.html
  python -m janus models --role ROLE          list model IDs the role's endpoint serves
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(argv=None):
    p = argparse.ArgumentParser(prog="janus")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    q = sub.add_parser("incidents")
    q.add_argument("--dataset", default=None)
    q.add_argument("--limit", type=int, default=20)
    q = sub.add_parser("investigate")
    q.add_argument("incident_id")
    q.add_argument("--force", action="store_true", help="investigate even if triage dismisses")
    sub.add_parser("eval-agents")
    q = sub.add_parser("pcap")
    q.add_argument("baseline")
    q.add_argument("suspect")
    sub.add_parser("demo")
    q = sub.add_parser("models")
    q.add_argument("--role", default="triage")
    a = p.parse_args(argv)

    if a.cmd == "build":
        from .pipeline import build
        r = build()
        for split, v in r["batadal"].items():
            s = v["score"]
            print(f"BATADAL {split}: S={s['S']:.3f} (S_TTD={s['S_TTD']:.3f}, S_CM={s['S_CM']:.3f}), "
                  f"{v['n_alerts']} alerts, {v['n_incidents']} incidents")
        g = r["gas"]
        print(f"Gas pipeline held-out: either-layer F1={g['either_layer_binary']['f1']:.3f}, "
              f"{g['n_alerts']} alerts, {g['n_incidents']} incidents "
              f"({g['incidents_with_both_layers']} cross-layer)")
        print("metrics: eval/results/metrics.json")

    elif a.cmd == "incidents":
        from .store import EvidenceStore
        for i in EvidenceStore().list_incidents(a.dataset, a.limit):
            dets = sorted({x["detector"] for x in i["alerts"]})
            print(f"{i['incident_id']}  {i['score']:7.2f}  {i['dataset']:<14} {i['asset']:<16} "
                  f"{i['t_start']} -> {i['t_end']}  layers={','.join(i['layers'])}  {','.join(dets)}")

    elif a.cmd == "investigate":
        from .agents.runner import investigate_incident, save_markdown
        rep = investigate_incident(a.incident_id, force=a.force)
        path = save_markdown(rep, ROOT / "demo" / "reports")
        print(path.read_text())

    elif a.cmd == "eval-agents":
        from .agents.runner import investigate_incident, save_markdown
        from .eval_agents import evaluate

        def run(iid):
            rep = investigate_incident(iid, force=True)
            save_markdown(rep, ROOT / "demo" / "reports")
            return rep
        s = evaluate(run)
        print(json.dumps({k: v for k, v in s.items() if k != "per_attack"}, indent=2))

    elif a.cmd == "pcap":
        from .detect.modbus_pcap import Baseline, detect, parse_pcap
        base = Baseline.learn(parse_pcap(a.baseline))
        recs = parse_pcap(a.suspect)
        for al in detect(recs, base, Path(a.suspect).stem):
            print(f"[{al.detector}] {al.asset} {al.t_start}..{al.t_end} score={al.score}: {al.detail}")

    elif a.cmd == "demo":
        from .demo import export
        print(f"live view written to {export()}; open it in a browser")

    elif a.cmd == "models":
        from .agents.llm import client_for, load_roles
        for m in client_for(load_roles()[a.role]).models.list():
            print(m.id)


if __name__ == "__main__":
    main()
