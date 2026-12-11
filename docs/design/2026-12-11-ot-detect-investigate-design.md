# OT Attack Detection and AI Investigation: Design

Date: 2026-12-11
Event: 2026 OT Hackathon, McGill (Dec 11 to 14), Track 1
Repository: hackathon GitHub organization

Status (Dec 11): built without Malcolm and ZenithVector for now. A local SQLite evidence store (`otsentry/store.py`) holds the records, alerts and incidents behind the same read-only agent tools, and nearest-neighbor search over the baseline year stands in for ZenithVector similarity search. The public captures are handled by the Modbus/TCP pcap detector (`otsentry/detect/modbus_pcap.py`). HAI is not wired in yet.

## 1. Intent

The system detects attacks on industrial control systems in two layers at once: the network traffic between controllers and supervisory hosts, and the physical process values the controllers report (pressure, flow, tank level). Every alert then goes to AI agents that triage it, pivot through the evidence in Malcolm and ZenithVector, and write an explanation an operator can act on. The value of the system is that an analyst receives one incident with its evidence already gathered and explained, instead of separate network and process alarms that someone has to reconcile by hand.

## 2. Goals, non-goals, anti-goals

Goals:

- Detect attacks in network traffic using the sessions, assets and protocol records in the shared Malcolm instance.
- Detect attacks in process values (pressure, flow, level) using the telemetry in the shared ZenithVector instance.
- Fuse network and process alerts that describe the same asset and time window into one incident.
- Run three agents on each incident: triage, investigation with pivots, and explanation.
- Measure detection quality on the labeled attacks in the loaded datasets, and measure whether the agents name the correct asset and attack.

Non-goals:

- Training large models. The agents use the provided API keys and the local models on the DGX Spark machines.
- Running our own Malcolm or ZenithVector. Both are shared hackathon services.
- Automated response. The agents recommend actions; they never write to a controller, a capture or a dataset.

Anti-goals (failure even if the demo runs):

- An agent states a fact that no Malcolm or ZenithVector record supports.
- A detection score reported in the demo that was not computed by `eval/` on the labeled test data.
- A detector tuned on test labels.

## 3. Constraints

- Malcolm (shared): ingests live captures and PCAPs from the testbeds and the 1553 bus, parses OT and IT protocols, and serves sessions, assets and anomalies. All four datasets are loaded.
- ZenithVector (shared): embeds OT telemetry, logs and documents into a searchable vector space with similarity search and retrieval. All four datasets are loaded.
- Datasets loaded in both services: HAI (ETRI), BATADAL (C-Town water distribution), the Mississippi State gas pipeline datasets, and the public ICS network capture collections.
- Models: OpenAI API key plus local models on the DGX Spark machines.
- Agents are read-only against both services.
- Commits carry no AI attribution and use type-tagged messages (`dev:`, `exp:`, `docs:`).

## 4. Approaches considered

A. BATADAL as the single backbone, with Modbus/TCP traffic synthesized from its rows so Malcolm sees packets for the same incidents. Cross-layer incidents exist, but the network evidence is ours, not field data. Rejected now that the other datasets are loaded, since synthetic packets weaken the network-detection results.

B. Each dataset used for the layer it actually records, with the gas pipeline set as the cross-layer backbone. **Chosen.** Each record in the Mississippi State gas pipeline data holds the Modbus transaction fields and the process values (pressure, setpoint, control mode) for the same instant, with attack classes labeled, so fused incidents come from recorded data rather than synthetic data. BATADAL and HAI give the process detectors larger and richer telemetry; the public captures give Malcolm-native network detection on raw packets.

C. Separate per-layer detectors with no fusion. Rejected because the agents would never see an incident that spans both layers, and that cross-layer story is the core of the goal.

## 5. Dataset roles

| Dataset | Layer | Used for |
|---|---|---|
| Gas pipeline (Mississippi State) | network and process, same records | cross-layer incidents; fusion and agent evaluation |
| BATADAL | process (level, flow, pressure, pump and valve state) | process detectors; physics checks on the C-Town network |
| HAI | process (boiler, turbine, water treatment) | process detectors on a second plant; generality check |
| Public ICS captures | network (raw packets) | Malcolm-based network detection |

## 6. Architecture

```
 Malcolm (shared)            ZenithVector (shared)
 sessions, Zeek/Suricata     telemetry, logs, documents (vectors)
        |                              |
   detect/network              detect/process
        \                            /
         ------- alert schema -------
                     |
                 fusion/  (asset + time window -> incident)
                     |
                 agents/  triage -> investigate -> explain
                     |
            incident report + ZenithVector case record
```

### 6.1 Network detection (`detect/network`)

- Pull Zeek protocol records (Modbus, DNP3, S7, EtherNet/IP as present), connection records and Suricata alerts from Malcolm's search API.
- Rules: writes from a host that is not an established master, function codes outside the baseline set for a master/slave pair, new master/slave pairs, request-rate bursts (flooding), and scans across unit IDs or registers.
- Baselines are learned from the attack-free portion of each capture set.

### 6.2 Process detection (`detect/process`)

Three scores per time window, each trained only on attack-free data:

1. Residual model: predict each sensor from the others and recent history; flag large prediction errors and name the sensors responsible.
2. Physics checks (BATADAL): a tank's level change must agree with the pump and valve flows into and out of it; pump status must agree with its flow.
3. ZenithVector distance: embed sliding windows of the sensor vector; a window far from its nearest attack-free neighbors scores high.

### 6.3 Gas pipeline cross-layer detection

Each gas pipeline record carries both layers, so its detector checks the Modbus fields (function code, address, command values) and the process values (pressure against setpoint, control mode, pump and solenoid state) together, and emits one network alert and one process alert per suspicious record with the same record ID.

### 6.4 Alert schema

Every detector emits the same JSON object: `alert_id`, `dataset`, `layer` (network or process), `asset` (host, unit ID, zone or sensor group), `t_start`, `t_end`, `score`, `detector`, `evidence` (list of Malcolm or ZenithVector record IDs), `features` (the sensors or fields that drove the score).

### 6.5 Fusion (`fusion/`)

Alerts on the same asset or zone whose time windows overlap, or fall within a configurable gap, join one incident. An incident with both layers ranks above a single-layer incident of equal score.

### 6.6 Agents (`agents/`)

All three agents use tool calling and read-only tools. Every factual sentence in their output carries at least one record ID, and a validator rejects output whose cited IDs do not exist.

- Triage: assigns severity, checks known false-positive patterns (maintenance writes from the engineering workstation, sensor dropouts), and decides whether the incident goes to investigation.
- Investigation: pivots with these tools:
  - `malcolm_sessions(host, t0, t1)`, `malcolm_protocol_records(host, t0, t1, protocol)`, `malcolm_alerts(t0, t1)`
  - `zv_similar_windows(window_id, k)`, `zv_similar_records(record_id, k)`
  - `zv_search_documents(query)` over MITRE ATT&CK for ICS, dataset documentation and control descriptions
  - `telemetry_window(dataset, sensors, t0, t1)`
- Explanation: writes the incident narrative (what happened, on which asset, through which channel, with what physical effect), maps it to ATT&CK for ICS techniques, and recommends next steps for the operator.

Model routing: one client for any OpenAI-compatible endpoint, set in config. Default: triage on a local DGX Spark model, investigation and explanation on the OpenAI API. Switching everything to local keeps OT data on site.

### 6.7 ZenithVector case memory

Each closed incident is written back to ZenithVector as an embedded case (summary, techniques, assets, evidence IDs), so later investigations retrieve similar past incidents.

## 7. Evaluation (`eval/`)

- BATADAL: the competition score S, combining time-to-detection and classification performance, computed on the test set.
- HAI: TaPR, the dataset's own range-based metric.
- Gas pipeline: per-attack-class precision, recall and F1.
- Public captures: per-attack precision and recall where labels exist.
- Agents: over the labeled attacks, the share of incidents where the agent names the correct asset and attack class, and the share of output sentences whose cited records exist and support them (checked by the validator plus a manual sample).

Results are computed once into `eval/results/` with a manifest; the demo and slides render from those stored files.

## 8. Repository layout

```
detect/network/    detect/process/    fusion/
agents/            clients/  (Malcolm, ZenithVector, model endpoints)
eval/              demo/     docs/
```

## 9. Decided as Claude's calls (check these)

- Approach B and the dataset roles in section 5.
- Model routing default: local triage, OpenAI for investigation and explanation.
- Agents are read-only and every claim must cite a record ID.
- Fused cross-layer incidents rank above single-layer incidents.

## 10. Left to the builder

- Endpoints, credentials and index names for Malcolm and ZenithVector (placeholders in `clients/` until known).
- How the gas pipeline records appear in each service (as parsed sessions in Malcolm, as records in ZenithVector, or both).
- Window length and stride for the process detectors, chosen on attack-free validation data.
- Which local model on the DGX Spark serves triage.
