# JANUS: Design

Date: 2026-12-11, updated as built
Event: 2026 OT Hackathon, McGill University, Montréal (December 11-14, 2026), Track 1
Repository: https://github.com/syemador/janus

## 1. Intent

JANUS detects attacks on industrial control systems in two layers at once: the network traffic between controllers and supervisory hosts, and the physical process values the controllers report (pressure, flow, tank level). Every incident then goes to AI agents that triage it, pivot through the evidence and write an explanation an operator can act on. The value of the system is that an analyst receives one incident with its evidence already gathered and explained, instead of separate network and process alarms that someone has to reconcile by hand.

Two further components test and extend that detection. A red-team agent attacks a hydraulic simulation of the plant until it has tried every action on the plant's attack surface, and reports which attacks JANUS misses. A Modbus/TCP honeypot of decoy PLCs turns any contact from an intruder into an alert on the network layer.

## 2. Goals, non-goals, anti-goals

Goals:

- Detect attacks in process values (pressure, flow, level) and in network traffic, and fuse alerts on the same asset and time into one incident.
- Run three agents on each incident (triage, investigation with pivots, explanation), with every claim citing a record.
- Measure detection on labeled attacks and measure whether the agents name the correct asset.
- Find the attacks JANUS misses before an attacker does, with a red-team campaign that covers the whole attack surface.
- Give the network layer a high-confidence signal with decoy controllers.

Non-goals:

- Training large models. The agents use an OpenAI-compatible endpoint: the OpenAI API or a local model on a DGX Spark.
- Automated response. The agents recommend actions; they never write to a controller, a capture or a dataset.
- Attacking anything outside the simulation. Red-team actions run only inside the hydraulic simulation, and the honeypot probe talks only to a honeypot on the same machine.

Anti-goals (failure even if the demo runs):

- An agent states a fact no evidence record supports.
- A reported number that was not computed into a result file by the pipeline.
- A detector tuned on test labels.

## 3. Constraints

- The shared Malcolm and ZenithVector instances hold the hackathon datasets. The current build uses a local SQLite evidence store behind the same read-only tool interface, so the agents do not change when the services are connected.
- Models: OpenAI API key (the organizers asked for `gpt-6.1-terra`) and local models on the DGX Spark machines.
- Commits carry no AI attribution and use type-tagged messages (`dev:`, `exp:`, `docs:`).

## 4. Approaches considered

A. BATADAL as the single backbone, with Modbus/TCP traffic synthesized from its rows. Rejected: synthetic packets weaken the network-detection results.

B. Each dataset used for the layer it records, with the Mississippi State gas pipeline set as the cross-layer backbone. **Chosen.** Each gas pipeline record holds the Modbus transaction fields and the process values for the same instant, so cross-layer incidents come from recorded data.

C. Separate per-layer detectors with no fusion. Rejected: the agents would never see an incident that spans both layers.

## 5. Components as built

| Component | Code | Data |
|---|---|---|
| Process detectors: residual model, control rule, never-seen state, replay | `janus/detect/process_batadal.py` | BATADAL; simulated C-Town weeks |
| Cross-layer classifiers | `janus/detect/gas.py` | Gas pipeline, first 70% trains, last 30% held out |
| Modbus/TCP rules | `janus/detect/modbus_pcap.py` | Any pcap pair (baseline, suspect) |
| Honeypot: decoy PLC10 and PLC11, request log, ingestion | `janus/honeypot/` | Requests to the decoys |
| Alert record, fusion, evidence store | `janus/schema.py`, `janus/fusion.py`, `janus/store.py` | All of the above |
| Agents: tools, prompts, routing, citation check | `janus/agents/` | Evidence store |
| Live attack view | `janus/demo.py` | BATADAL test set, CTOWN.INP |
| Red-team campaign: attack surface, simulation, blue team, video page | `janus/redteam/` | CTOWN.INP through WNTR |
| README result rendering | `janus/report.py` | `eval/results/*.json` |

## 6. Decisions

- Agents are read-only, and every claim must cite an existing record ID; a validator gives one repair round.
- Ground-truth labels never enter the evidence store.
- Incidents with both layers rank 1.5 times higher; each extra independent detector adds 10%.
- All three agent roles and the red-team planner run on `gpt-6.1-terra` with `reasoning_effort: none`, the setting under which that model accepts tool calls on `/v1/chat/completions`. A DGX Spark endpoint replaces any role through `config.yaml`.
- The investigation agent has `pump_pressure_agreement`, because a replay attack makes the concealed signals look normal and the independent pressure sensor witnesses the pump's actual state.
- Red-team campaign: every concealment level of an action reuses the same simulated week (one seed per action), so only the reported data changes between tests. The simulation blue team's threshold comes from attack-free weeks only.
- Results are computed once into `eval/results/` and the README's result blocks are rendered from those files.

## 7. Evaluation as built

- BATADAL: competition score S on the test set, scored once after tuning on training set 2.
- Gas pipeline: per-class recall for each layer and either-layer binary precision, recall and F1 on the held-out 30%.
- Agents: asset hit rate over the seven BATADAL test attacks and the share of claims fully cited.
- Red team: harmful attacks, detections during the attack, misses and median time to first alarm, per concealment level.

## 8. Findings that shape the next step

The campaign shows that replay inside one zone does not hide an attack from the process detectors, while replay of every reading in the plant from the SCADA server can. That path needs controls outside the SCADA data stream: the honeypot, network monitoring of the SCADA server's and engineering workstation's commands, and an independent measurement path. Connecting JANUS to Malcolm brings the network monitoring; the hackathon testbed captures and the HAI dataset are the next data sources.
