import json
from types import SimpleNamespace

import pandas as pd
import pytest

from janus import fusion
from janus.agents.llm import RoleConfig
from janus.agents.runner import investigate_incident, to_markdown
from janus.metrics import batadal_score
from janus.schema import Alert
from janus.store import EvidenceStore


def test_batadal_score_perfect_and_missed():
    idx = pd.date_range("2017-01-01", periods=48, freq="h")
    atk = SimpleNamespace(attack_id=1, t_start=idx[10], t_end=idx[19])
    truth = pd.Series(False, index=idx)
    truth.loc[idx[10]:idx[19]] = True
    s = batadal_score(truth, [atk])
    assert s["S"] == pytest.approx(1.0)
    s = batadal_score(pd.Series(False, index=idx), [atk])
    assert s["S_TTD"] == 0 and s["tpr"] == 0 and s["tnr"] == 1


def _alert(layer, t0, t1, asset="modbus-slave-4", det="d"):
    return Alert("gas", layer, det, asset, t0, t1, 1.0, ["gas:1"])


def test_fusion_joins_layers_and_splits_on_gap():
    al = [_alert("network", "2014-12-16T10:00:00", "2014-12-16T10:00:05", det="n"),
          _alert("process", "2014-12-16T10:00:10", "2014-12-16T10:00:20", det="p"),
          _alert("process", "2014-12-16T11:00:00", "2014-12-16T11:00:01", det="p")]
    inc = fusion.fuse(al)
    assert len(inc) == 2
    top = inc[0]
    assert top.layers == ["network", "process"] and len(top.alerts) == 2
    assert top.score > inc[1].score


def test_modbus_pcap_rules(tmp_path):
    from scapy.all import IP, TCP, Raw, wrpcap

    from janus.detect.modbus_pcap import Baseline, detect, parse_pcap

    def pkt(src, dst, fc, t, tid, sport=40000, data=b"\x00\x01\x00\x02"):
        pdu = bytes([fc]) + data
        mbap = tid.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01"
        p = IP(src=src, dst=dst) / TCP(sport=sport, dport=502) / Raw(mbap + pdu)
        p.time = t
        return p

    base = [pkt("10.0.0.10", "10.0.0.20", 3, 1000 + i, i) for i in range(30)]
    sus = [pkt("10.0.0.10", "10.0.0.20", 3, 2000 + i, i) for i in range(10)]
    sus += [pkt("10.0.0.66", "10.0.0.20", 6, 2005, 99, 41000)]
    sus += [pkt("10.0.0.10", "10.0.0.20", 8, 2006, 100)]
    wrpcap(str(tmp_path / "base.pcap"), base)
    wrpcap(str(tmp_path / "sus.pcap"), sus)
    b = Baseline.learn(parse_pcap(tmp_path / "base.pcap"))
    kinds = {a.detector for a in detect(parse_pcap(tmp_path / "sus.pcap"), b, "sus")}
    assert {"unknown_master", "unusual_function"} <= kinds


class FakeClient:
    """Scripted stand-in for an OpenAI-compatible client."""

    def __init__(self, script):
        self.script = list(script)
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        step = self.script.pop(0)
        if "tool" in step:
            call = SimpleNamespace(id="c1", function=SimpleNamespace(
                name=step["tool"], arguments=json.dumps(step["args"])))
            msg = SimpleNamespace(content="", tool_calls=[call])
        else:
            msg = SimpleNamespace(content=json.dumps(step["answer"]), tool_calls=None)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


def test_agent_chain_with_citation_repair(tmp_path):
    store = EvidenceStore(tmp_path / "e.sqlite")
    rid = "batadal:test:2017-01-16T09:00:00"
    store.put_records("batadal:test", pd.DataFrame([{"L_T3": 0.5}]), [rid],
                      ["2017-01-16T09:00:00"])
    al = Alert("batadal:test", "process", "residual", "T3", "2017-01-16T09:00:00",
               "2017-01-16T09:00:00", 5.0, [rid], ["L_T3"], "test")
    store.put_alerts([al])
    inc = fusion.fuse([al])[0]
    store.put_incidents([inc])
    iid = inc.incident_id
    roles = {r: RoleConfig(model="fake") for r in ("triage", "investigate", "explain")}
    clients = {
        "triage": FakeClient([
            {"tool": "get_incident", "args": {"incident_id": iid}},
            {"answer": {"severity": "high", "verdict": "investigate",
                        "rationale": [{"text": "T3 low", "evidence": ["batadal:test:BOGUS"]}]}},
            {"answer": {"severity": "high", "verdict": "investigate",
                        "rationale": [{"text": "T3 low", "evidence": [rid]}]}}]),
        "investigate": FakeClient([
            {"tool": "control_logic", "args": {"actuator": "PU4"}},
            {"answer": {"hypothesis": "L_T3 spoofed", "attack_type": "replay",
                        "affected_assets": ["T3", "PU4"], "confidence": "medium",
                        "pivots": [{"question": "q", "tool": "control_logic", "finding": "f",
                                    "evidence": [al.alert_id]}],
                        "findings": [{"text": "t", "evidence": [iid]}]}}]),
        "explain": FakeClient([
            {"answer": {"title": "T3", "summary": "s",
                        "narrative": [{"text": "n", "evidence": [rid]}],
                        "techniques": [{"id": "T0856", "name": "Spoof Reporting Message",
                                        "why": "w", "evidence": [rid]}],
                        "physical_impact": "p", "recommended_actions": ["a"]}}]),
    }
    rep = investigate_incident(iid, store, roles, clients)
    assert rep["status"] == "explained"
    assert rep["triage"]["errors"] == []  # repaired after one round
    assert rep["citations"]["explain"] == {"claims": 2, "fully_cited": 2}
    assert "T0856" in to_markdown(rep)


def test_redteam_surface_and_concealment():
    import numpy as np
    from janus.redteam.plant import CONCEALMENT, attack_surface
    from janus.redteam.sim import COLUMNS, conceal

    surface = attack_surface()
    ids = [a.action_id for a in surface]
    assert len(ids) == len(set(ids)) and len(ids) >= 50
    assert {"PU4-thresholds-drain", "V2-force_on", "L_T7-spoof_high"} <= set(ids)
    assert CONCEALMENT[0] == "none" and CONCEALMENT[-1] == "replay_plant"
    idx = pd.date_range("2030-01-01", periods=96, freq="h")
    true = pd.DataFrame(np.arange(96 * len(COLUMNS), dtype=float).reshape(96, -1), index=idx,
                        columns=COLUMNS)
    rep = conceal(true, "T3", 48, 72, "replay")
    assert (rep["L_T3"].iloc[48:72].values == true["L_T3"].iloc[24:48].values).all()
    assert (rep["L_T1"] == true["L_T1"]).all()  # other zones untouched
    assert (conceal(true, "T3", 48, 72, "none") == true).all().all()


def test_honeypot_logs_every_request_and_raises_one_incident(tmp_path):
    import json as _json

    from janus.honeypot import ingest as HI
    from janus.honeypot import probe as HP
    from janus.honeypot.server import Honeypot

    log = tmp_path / "hp.jsonl"
    hp = Honeypot(log)
    port = hp.start_in_thread()
    try:
        steps = dict(HP.run(port))
    finally:
        hp.stop()
    assert steps["unit 1: read device identification"] == "exception 11"  # not a decoy unit
    assert steps["unit 10: read device identification"].startswith("device C-Town Water")
    assert steps["unit 10: read holding registers 0-6"].startswith("registers")
    assert steps["unit 11: unsupported function code 90"] == "exception 1"
    events = [_json.loads(l) for l in log.read_text().splitlines()]
    kinds = {e["kind"] for e in events}
    assert {"connect", "discovery", "read", "write"} <= kinds
    write = next(e for e in events if e["function"] == 6)
    assert write["decoy"] == "PLC10" and write["address"] == 6 and write["values"] == [900]
    store = EvidenceStore(tmp_path / "e.sqlite")
    incidents = HI.ingest(log, store)
    assert len(incidents) == 1  # one source host, one burst
    dets = {a.detector for a in incidents[0].alerts}
    assert dets == {"honeypot_discovery", "honeypot_read", "honeypot_write"}
    assert incidents[0].score >= 10
    assert store.has_records(incidents[0].alerts[0].evidence[:1])
