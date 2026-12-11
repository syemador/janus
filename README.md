# JANUS

JANUS detects attacks on industrial control systems in two layers, the network traffic between controllers and supervisory hosts and the physical process values the controllers report (pressure, flow, tank level), and hands every incident to AI agents that triage it, investigate it through evidence pivots, and explain it to the operator with every claim tied to a record.

The name comes from the Roman god with two faces: JANUS watches the network and the process at the same time.

JANUS was built for the 2026 OT Hackathon, taking place December 11-14, 2026, at McGill University in Montréal.

The full design connects to Malcolm as the capture-and-search layer and to ZenithVector as the vector store for telemetry, logs and documents. In the current build, a local SQLite evidence store stands in for both services behind the same read-only tool interface, so the agents do not change when the services are connected.

## What runs today

| Part | Data | Method |
|---|---|---|
| Process detection | BATADAL (C-Town water network) | per-sensor residual model, controller-logic check, never-seen actuator state, exact replay of earlier readings |
| Cross-layer detection | Mississippi State gas pipeline | one classifier on Modbus network fields and timing, one on process fields; each transaction is judged by both |
| Network detection | any Modbus/TCP pcap | unknown master, new master/slave pair, unusual function code, request-rate burst, exception storm |
| Fusion | all | alerts on the same asset and overlapping time join one incident; cross-layer incidents rank higher |
| Agents | all | triage, investigation, explanation; any OpenAI-compatible endpoint (OpenAI API or a local model on a DGX Spark) |

## Live attack view

`python -m janus demo` writes `demo/janus_live.html`, a single page that replays the BATADAL test set hour by hour. Open it in any browser; it needs no server.

- The C-Town schematic, drawn from CTOWN.INP, rings a zone in red when JANUS raises an alarm there and in dashed amber while an attack runs undetected. Pumps, tanks and pressure sensors turn violet while the attacker replays their readings.
- The compromise graph shows each attack's path from the attacker through the controller it took over to the pumps and tank it drives, the replayed readings that reach the operator's HMI, and the point at which JANUS detected it.
- The zone trend plots the tank level, the pumps' reported state and the discharge pressure, so the disagreement between replayed readings and the pressure sensor is visible as it happens.
- The alarm feed lists the alerts as they open, and the incident panel shows the agents' finding once an investigation has run.

"Show what the attacker did" switches the published ground truth on and off, so the same replay can show the operator's view and the attacker's view.

![JANUS live view during attack 8](docs/live-view.png)

## Results

Computed once by `python -m janus build` into `eval/results/metrics.json`.

BATADAL, scored with the competition metric S (0.5 time-to-detection, 0.5 classification). Detector settings were tuned on training set 2; the test set was scored once.

| Split | S | S_TTD | S_CM | TPR | TNR |
|---|---|---|---|---|---|
| training set 2 | 0.965 | 0.980 | 0.950 | 0.945 | 0.955 |
| test set | 0.958 | 0.956 | 0.961 | 0.966 | 0.955 |

All seven test attacks are detected. The earliest flag comes 0 to 8 hours after each attack starts. The replay detector finds the concealment in test attacks 12 and 13 directly, and the never-seen-state detector finds the pump PU3 activation in attacks 10 and 11.

Gas pipeline, held-out last 30% of the capture. Recall per attack class shows that the two layers see different attacks:

| Class | Network-layer recall | Process-layer recall |
|---|---|---|
| Recon | 1.000 | 0.000 |
| MFCI (function code injection) | 1.000 | 0.005 |
| DoS | 0.389 | 0.000 |
| NMRI (naive response injection) | 0.000 | 0.453 |
| CMRI (complex response injection) | 0.005 | 0.581 |
| MSCI (state command injection) | 0.003 | 0.182 |
| MPCI (parameter command injection) | 0.004 | 0.405 |

With either layer flagging, the held-out binary detection reaches recall 0.625 at precision 0.690. Neither layer alone covers the attack set, and that gap is the reason the fusion step exists.

## Agents

Each agent reads evidence only through the tools in `janus/agents/tools.py`:

- `get_incident`, `get_alert` and `get_records` read the incident, its alerts and the evidence records they cite.
- `telemetry_window` returns the readings around an incident.
- `concurrent_alerts` lists alerts on other assets in the same window.
- `baseline_profile` and `nearest_baseline_states` compare a reading with the attack-free baseline year.
- `control_logic` returns a pump's or valve's switching rule from CTOWN.INP.
- `pump_pressure_agreement` checks whether a station's discharge pressure still follows its reported pump state. The pressure sensor is a separate device, so it shows the real pump state when the status readings are replayed.
- `plant_context` describes the plant.
- `lookup_techniques` maps a finding to MITRE ATT&CK for ICS.

Every claim in an agent's answer must cite record, alert or incident IDs. A validator rejects IDs that do not exist and gives the agent one round to repair its answer. Ground-truth labels never enter the evidence store, so the agents cannot read them.

## Setup

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
scripts/fetch_data.sh
python -m janus build                      # detectors, evidence store, metrics
python -m janus incidents --dataset batadal:test
export OPENAI_API_KEY=...                     # or point config.yaml at a DGX Spark endpoint
python -m janus models --role investigate  # check which model IDs the endpoint serves
python -m janus investigate <INCIDENT_ID>  # report printed and saved to demo/reports/
python -m janus eval-agents                # agents on all seven BATADAL test attacks
python -m janus pcap baseline.pcap suspect.pcap
python -m janus demo                          # live attack view in demo/janus_live.html
pytest -q
```

`config.yaml` sets the endpoint, model and key variable for each agent role. Set the model IDs to ones your key serves.

## Layout

```
janus/data/        dataset loaders and BATADAL attack windows
janus/assets.py    C-Town zones and controller rules from CTOWN.INP
janus/detect/      process, gas pipeline and Modbus/TCP detectors
janus/fusion.py    alerts to incidents
janus/store.py     evidence store (stands in for Malcolm and ZenithVector)
janus/agents/      tools, prompts, routing, citation validator, agent loop
eval/results/         stored metrics and build manifest
docs/design/          design document
```

## Data sources

- BATADAL: https://www.batadal.net/data.html (Taormina et al., J. Water Resour. Plann. Manage., 2018)
- Gas pipeline: Morris and Gao (2014); Turnipseed, Mississippi State University thesis (2015)
