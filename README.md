# JANUS

JANUS detects attacks on industrial control systems in two layers at once: the network traffic between controllers and supervisory hosts, and the physical process values the controllers report (pressure, flow, tank level). Every incident goes to AI agents that triage it, investigate it by pivoting through the evidence, and explain it to the operator with every claim tied to a record. A red-team agent attacks a hydraulic simulation of the plant until it has tried every attack on the plant's attack surface, so the detection gaps show up before an attacker finds them, and a Modbus/TCP honeypot of decoy controllers turns any contact from an intruder into an alert.

The name comes from the Roman god with two faces: JANUS watches the network and the process at the same time.

JANUS was built for the 2026 OT Hackathon, taking place December 11-14, 2026, at McGill University in Montréal.

## Contents

- [What JANUS does](#what-janus-does)
- [How it works](#how-it-works)
  - [Data sources](#data-sources)
  - [Detection](#detection)
  - [Alerts, fusion and the evidence store](#alerts-fusion-and-the-evidence-store)
  - [Investigation agents](#investigation-agents)
  - [Live attack view](#live-attack-view)
  - [Red-team campaign](#red-team-campaign)
  - [Honeypot](#honeypot)
- [Results](#results)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Configuration](#configuration)
- [Reproducibility](#reproducibility)
- [Repository layout](#repository-layout)
- [Current reach of the design](#current-reach-of-the-design)
- [Glossary](#glossary)
- [References](#references)

## What JANUS does

An attack on a water utility leaves traces in two places. The network carries the attacker's commands and reconnaissance. The process carries the physical effect: a pump that runs when it should not, a tank that drains, a pressure that no longer matches the pump's reported state. Attackers who know this hide the physical effect by replaying old sensor readings to the operator's screen, so a monitor that watches only one layer misses the attack.

JANUS covers both layers and the work an analyst does after an alarm:

1. **Detect.** Process detectors read the plant's sensor values; network detectors read Modbus traffic and the honeypot's request log.
2. **Fuse.** Alerts on the same asset and overlapping time join one incident, and an incident with alerts from both layers ranks higher.
3. **Investigate.** Three agents triage the incident, pivot through telemetry, baselines and controller logic, and write a report mapped to MITRE ATT&CK for ICS. A validator rejects any claim that cites a record the evidence store does not hold.
4. **Attack itself.** A red-team agent runs every attack on a hydraulic simulation of the plant, escalates how it hides each harmful attack, and records which ones JANUS misses.
5. **Deceive.** Decoy PLCs answer like pumping-station controllers; no legitimate system talks to them, so every request they receive is an alert.

```mermaid
flowchart LR
  subgraph Sources["Data sources"]
    B["BATADAL C-Town<br/>hourly SCADA readings"]
    S["C-Town hydraulic simulation<br/>EPANET through WNTR"]
    G["Mississippi State gas pipeline<br/>Modbus transactions"]
    P["Modbus/TCP packet captures"]
    H["Honeypot<br/>decoy PLC request log"]
  end
  subgraph Detect["Detection"]
    D1["Process detectors<br/>residual, control rule,<br/>never-seen state, replay"]
    D2["Cross-layer classifiers<br/>network fields and<br/>process fields"]
    D3["Modbus rules<br/>unknown master, new pair,<br/>unusual function code"]
    D4["Honeypot contacts<br/>discovery, read, write"]
  end
  B --> D1
  S --> D1
  G --> D2
  P --> D3
  H --> D4
  D1 & D2 & D3 & D4 --> A["Common alert record"]
  A --> F["Fusion<br/>same asset, overlapping time"]
  F --> E[("Evidence store<br/>records, alerts, incidents")]
  E --> T["Triage agent"] --> I["Investigation agent"] --> X["Explanation agent"]
  X --> R["Incident report<br/>every claim cited"]
  E --> L["Live attack view"]
  R --> L
```

## How it works

### Data sources

| Source | Layer | What JANUS does with it |
|---|---|---|
| [BATADAL](https://www.batadal.net/data.html) (C-Town water network) | Process: 7 tank levels, 11 pumps, 1 valve, 12 junction pressures, hourly | Fits the process detectors on the attack-free year, tunes them on training set 2, scores them once on the test set |
| [Mississippi State gas pipeline](https://sites.google.com/a/uah.edu/tommy-morris-uah/ics-data-sets) | Network and process in the same Modbus transaction | Trains one classifier on the network fields and one on the process fields of each transaction |
| Modbus/TCP packet captures | Network | Learns which hosts act as masters and which function codes each pair uses, then flags departures |
| C-Town hydraulic simulation | Process | Runs the red-team campaign: the EPANET model of C-Town (CTOWN.INP) simulated with WNTR, week by week, with and without each attack |
| Honeypot log | Network | Records every connection and request the decoy PLCs receive |

`scripts/fetch_data.sh` downloads BATADAL and the gas pipeline set into `data/raw/`; the [quick start](#quick-start) gives the same downloads as Windows commands.

### Detection

**Process detectors (BATADAL and the simulation).** Four detectors read the hourly sensor values. All four are fitted on attack-free data only.

- *Residual model.* One gradient-boosted regressor per continuous sensor predicts the sensor from every other sensor and the hour of day. A sustained prediction error means the readings no longer agree with each other, which is what manipulated pumps and spoofed or replayed readings produce. Smoothing, threshold and minimum duration were tuned on BATADAL training set 2, never on the test set.
- *Control rule.* Each pump and the valve switch on the level of one tank, with the thresholds written in the `[CONTROLS]` section of CTOWN.INP. A reported pump state that contradicts the reported tank level raises an alarm.
- *Never-seen state.* A pump that never ran during the attack-free year raises an alarm when it runs.
- *Replay.* A 12-hour block of a zone's readings that repeats an earlier block exactly is the signature of a replay attack.

**Cross-layer classifiers (gas pipeline).** Each Modbus transaction carries network fields (slave address, function code, length, CRC rate, command or response) and, where present, process fields (setpoint, PID gains, control mode, pump, solenoid, pressure). One classifier reads the network fields plus the timing between transactions; a second reads the process fields plus the last known pressure and setpoint. The first 70% of the capture trains both; the last 30% is held out.

**Modbus/TCP rules (packet captures).** From attack-free traffic JANUS learns the master hosts, the master-to-slave pairs, the function codes each pair uses and each master's peak request rate. It then flags an unknown master, a new pair, an unusual function code (a write or a diagnostic on a pair that only ever read), a request-rate burst and a storm of exception responses.

**Honeypot contacts.** Any request to a decoy PLC is an alert: a write scores 10, a read 7 and discovery (device identification, diagnostics, unit sweeps, unsupported function codes, bare TCP connects) 6.

### Alerts, fusion and the evidence store

Every detector emits the same alert record: dataset, layer (network or process), detector, asset, start and end time, score, the IDs of the evidence records, the sensors or fields that drove the score, and a sentence of detail. Fusion joins alerts on the same asset whose windows overlap or sit within a gap (6 hours for hourly SCADA data, 30 seconds for gas pipeline transactions, 60 seconds for network data) into one incident. An incident that holds both layers scores 1.5 times higher, and each additional independent detector adds 10%.

The evidence store is a SQLite file (`data/processed/evidence.sqlite`) holding every record an alert cites, every alert, every incident and every agent report. Record IDs name their source: `batadal:test:2017-01-16T11:00:00`, `gas:235467`, `modbus:capture:42`, `honeypot:17`. Ground-truth labels never enter the store, so the agents cannot read them.

### Investigation agents

Three agents work each incident in turn. Each one calls read-only tools and answers with a JSON object in which every claim lists the IDs that support it.

```mermaid
sequenceDiagram
  participant F as Fusion
  participant T as Triage agent
  participant I as Investigation agent
  participant S as Evidence store
  participant X as Explanation agent
  participant V as Citation check
  F->>T: incident
  T->>S: get_incident, concurrent_alerts, plant_context
  T->>V: severity, verdict, cited rationale
  V-->>T: unknown IDs get one repair round
  T->>I: verdict investigate
  loop pivots
    I->>S: telemetry_window, baseline_profile, nearest_baseline_states,<br/>control_logic, pump_pressure_agreement, concurrent_alerts
  end
  I->>V: hypothesis, pivots, findings
  I->>X: triage and investigation results
  X->>S: lookup_techniques, get_records
  X->>V: report with ATT&CK for ICS techniques
  V-->>X: pass
```

| Tool | What it returns |
|---|---|
| `get_incident`, `get_alert`, `get_records` | The incident, its alerts and the records they cite |
| `telemetry_window` | Readings of one dataset between two times, evenly sampled |
| `concurrent_alerts` | Alerts on any asset in the same window |
| `baseline_profile` | Mean, spread and percentiles of a sensor over the attack-free year |
| `nearest_baseline_states` | The closest normal hours to a given hour, and how unusual the distance is |
| `control_logic` | A pump's or the valve's switching thresholds from CTOWN.INP |
| `pump_pressure_agreement` | Whether a station's discharge pressure still follows its reported pump state; the pressure sensor is a separate device, so it shows the actual pump state when the status readings are replayed |
| `plant_context` | The plant, its zones, and the gas pipeline's attack classes |
| `lookup_techniques` | MITRE ATT&CK for ICS techniques for a detector or an attack class |

The investigation prompt tells the agent that replay attacks make concealed signals look normal, so the one signal that deviates may be the only honest witness, and that it has to test both explanations before choosing. On BATADAL test attack 8, the agent used `pump_pressure_agreement` to find that the correlation between the T3 station's reported pump state and its discharge pressure fell from 0.96 in the baseline year to 0.31 during the incident. It also found that pump PU4 reported the same five hourly flow values every afternoon, and concluded that the PU4 readings were replayed. That conclusion matches the published description of the attack.

`config.yaml` routes each agent to any OpenAI-compatible endpoint: the OpenAI API, or a local model on a DGX Spark served by vLLM, Ollama or llama.cpp.

### Live attack view

`python -m janus demo` writes `demo/janus_live.html`, one page that replays the BATADAL test set hour by hour and needs no server.

- The C-Town schematic, drawn from CTOWN.INP, rings a zone in red when JANUS raises an alarm there and in dashed amber while an attack runs undetected. Tanks, pumps and pressure sensors turn violet while the attacker replays their readings.
- The compromise graph shows each attack's path from the attacker through the controller it took over to the pumps and tank it drives, the replayed readings that reach the operator's screen, and the hour JANUS detected it.
- The zone trend plots the tank level, the pumps' reported state and the discharge pressure, so the disagreement between replayed readings and the pressure sensor is visible as it happens.
- The alarm feed lists alerts as they open, and the incident panel shows the agents' finding once an investigation has run.

"Show what the attacker did" switches the published attack descriptions on and off, so the same replay shows the attacker's view or only what an operator with JANUS sees.

![JANUS live view during BATADAL attack 8](docs/live-view.png)

### Red-team campaign

`python -m janus redteam` runs an attack agent against the hydraulic simulation of C-Town while JANUS watches the simulated SCADA data. Every action runs only inside the simulation. The plant's attack surface holds 54 actions:

- changing a pump's or the valve's switching thresholds through a program download to its PLC (MITRE ATT&CK for ICS T0843 Program Download, T0836 Modify Parameter);
- commanding a pump or the valve on or off from the SCADA server (T0855 Unauthorized Command Message);
- falsifying a tank level on the link between two PLCs (T0830 Adversary-in-the-Middle).

```mermaid
flowchart TD
  S["Attack surface<br/>54 actions"] --> N{"Untried action left?"}
  N -- no --> D["Coverage complete<br/>results file, video page"]
  N -- yes --> R["Simulate the week with and without the attack<br/>one seed per action"]
  R --> L0["Concealment: none"]
  L0 --> J["JANUS reads what SCADA reports"]
  J --> H{"Did the attack harm the process?"}
  H -- no --> N
  H -- yes --> Q{"Alarm during the attack?"}
  Q -- "no: detection gap" --> N
  Q -- yes --> M{"Stronger concealment left?"}
  M -- yes --> L1["Next level: replay, noisy replay,<br/>zone replay, plant-wide replay"]
  L1 --> J
  M -- no --> N
```

An attack counts as harmful when, compared with the same week without the attack, a tank drains to 0.3 m or less, a tank fills to within 5 cm of its overflow level, the network gains more than 50 junction-hours below 10 m of service pressure (and more than 20% over the attack-free week), or a pump switches more than 10 times in the 60-hour attack window and more than three times as often as in the attack-free week. The five concealment levels are:

| Level | What the attacker replays to SCADA |
|---|---|
| `none` | Nothing |
| `replay` | A 24-hour recording of the attacked tank's level and its pumps' flow and status |
| `replay_noisy` | The same recording with added noise, so exact-repeat checks fail |
| `replay_all` | Every reading of the attacked zone, pressures included |
| `replay_plant` | Every reading in the plant, sent from the compromised SCADA server |

The attacked week and the attack-free week of each action share one random seed, and every concealment level of an action reuses the same simulated week, so the only thing that changes between tests is the data SCADA reports. The blue team for the campaign is the same set of JANUS process detectors, fitted on 16 attack-free simulated weeks; its alarm threshold is the highest score seen on 6 further attack-free weeks plus 15%.

`demo/janus_redteam.html` plays the campaign like a video. The vulnerability graph runs from the attacker through the entry points (remote-access VPN, corporate network), the control centre (SCADA server, operator HMI, engineering workstation, historian), the nine PLCs and the field devices to the seven tanks. Each attack's path lights up hop by hop with its ATT&CK technique ID, harmed tanks turn red, and the PLC, pumps and tank of every missed attack get a violet outline. Beside the graph, the tank gauges compare the actual level with the level the operator sees, the zone chart marks JANUS's alarms, and the findings table records which concealment levels JANUS caught. `--video` also renders a highlight reel to `demo/janus_redteam.mp4`, and `--planner llm` lets the model in `config.yaml` (role `redteam`) choose each next attack through tool calls instead of the systematic walk.

```mermaid
flowchart LR
  ATK(["Attacker"]) -->|"T0822 External Remote Services"| VPN["Remote-access VPN"]
  ATK -->|"T0817 Drive-by Compromise"| CORP["Corporate network"]
  VPN -->|"T0886 Remote Services"| EWS["Engineering workstation"]
  VPN -->|"T0886 Remote Services"| SCADA["SCADA server"]
  EWS -->|"T0843 Program Download"| PLC["PLC1, PLC3, PLC5<br/>pump and valve controllers"]
  SCADA -->|"T0855 Unauthorized Command Message"| PLC
  CORP -->|"T0830 Adversary-in-the-Middle"| LINK["Level links between PLCs<br/>PLC2 to PLC1, PLC4 to PLC3,<br/>PLC6, PLC7, PLC9 to PLC5"]
  LINK --> PLC
  PLC -->|"T0836 Modify Parameter"| ACT["Pumps PU1 to PU11, valve V2"]
  ACT --> TANK["Tanks T1 to T7<br/>service pressure"]
  SCADA -->|"T0856 Spoof Reporting Message"| HMI["Operator HMI and JANUS"]
  SCADA -.->|"discovery, reads, writes"| HP{{"Decoy PLC10, PLC11<br/>honeypot"}}
  HP -.->|"every contact is an alert"| J["JANUS"]
```

The PLC map in `janus/redteam/plant.py` follows the controller roles named in the BATADAL attack descriptions (PLC1 drives PU1 and PU2 on the T1 level sent by PLC2; PLC3 drives V2, PU4 and PU5; PLC5 drives PU10 and PU11). Roles the descriptions do not name are marked as inferred.

![Red-team campaign: PU4 forced on through PLC3 overfills tank T3](docs/redteam.png)

### Honeypot

A honeypot is a decoy system that no legitimate user or process is configured to contact, so anything that touches it is an intruder or a misconfiguration. The JANUS honeypot puts two decoy PLCs on the control network. Each decoy answers Modbus/TCP like a pumping-station controller, so a scan or a probe finds a plausible device and the log records what the visitor asked for:

- device identification returns a generic product (`C-Town Water / FC-200 field controller / 2.1.4`);
- holding and input registers carry a tank level, two pump flows and two pressures taken from normal C-Town operation, advancing one row per wall-clock hour;
- coils carry the pump run states;
- writes take effect, so an attacker reads back the value it wrote;
- unit IDs the honeypot does not serve answer with exception 11, and unsupported function codes with exception 1, both of which the log records as discovery.

| Decoy | Unit ID | Replays the readings of |
|---|---|---|
| PLC10 | 10 | Zone T3: pumps PU4 and PU5, pressures P_J256 and P_J300 |
| PLC11 | 11 | Zone T5: pumps PU8 and PU9, pressures P_J306 and P_J302 |

Register map of each decoy: 0 tank level (cm), 1 pump A flow (0.1 L/s), 2 pump B flow (0.1 L/s), 3 discharge pressure (dm), 4 suction pressure (dm), 5 pump A start level (cm), 6 pump A stop level (cm), 7 to 15 spare. Coils: 0 pump A run, 1 pump B run.

```mermaid
sequenceDiagram
  participant A as Attacker host
  participant D as Decoy PLC10, unit 10
  participant L as Honeypot log
  participant J as JANUS
  A->>D: Read Device Identification
  D-->>A: C-Town Water / FC-200 field controller
  D->>L: discovery
  A->>D: Read Holding Registers 0-6
  D-->>A: level, flows, pressures, setpoints
  D->>L: read
  A->>D: Write Single Register 6 = 900
  D-->>A: echo, and register 6 now reads 900
  D->>L: write
  L->>J: ingest: one incident per source host and burst
```

`python -m janus honeypot demo` starts the decoys on this machine, runs a scripted probe against them, ingests the log and lists the incident. A session looks like the one below; the register values follow the clock, and incident IDs differ from run to run.

```
decoys listening on 127.0.0.1:43537
  unit 1: read device identification            exception 11
  unit 5: read device identification            exception 11
  unit 10: read device identification           device C-Town Water / FC-200 field controller / 2.1.4
  unit 11: read device identification           device C-Town Water / FC-200 field controller / 2.1.4
  unit 10: read holding registers 0-6           registers 362, 340, 0, 853, 217, 300, 530
  unit 10: read pump coils 0-1                  ok
  unit 10: write pump A stop level 900 cm       ok
  unit 10: switch pump B on                     ok
  unit 11: unsupported function code 90         exception 1
1 honeypot incident(s) in the evidence store
I-c9132645ab  score  12.0  source 127.0.0.1  honeypot_discovery, honeypot_read, honeypot_write
```

For a deployment, `python -m janus honeypot serve --port 502` runs the decoys until stopped (port 502 is the Modbus default and needs administrator rights on Linux), and `python -m janus honeypot ingest` turns the log into incidents the agents can investigate. The probe refuses any address other than this machine.

The honeypot covers the network path the red-team campaign showed JANUS cannot see in process data: an attacker who controls the SCADA server and replays the whole plant. Such an attacker still has to find and command the controllers, and a sweep of the field network or a command to the wrong unit reaches a decoy. An attacker who reads the controller list from the SCADA server's configuration and never touches a decoy stays out of the honeypot's view; network monitoring of the SCADA server's own commands is the control for that case.

## Results

Every result block below is rendered from the result files in `eval/results/` by `python -m janus report`.

### Process detection on BATADAL

BATADAL scores a detector with S = 0.5 × S_TTD + 0.5 × S_CM, where S_TTD rewards early detection and S_CM is the mean of the true positive and true negative rates.

<!-- janus:batadal -->
| Split | S | S_TTD | S_CM | True positive rate | True negative rate |
|---|---|---|---|---|---|
| Training set 2 (tuning) | 0.965 | 0.980 | 0.950 | 0.945 | 0.955 |
| Test set (scored once) | 0.958 | 0.956 | 0.961 | 0.966 | 0.955 |

On the test set JANUS detects 7 of 7 attacks. Hours from each attack's start to the first alarm: attack 8: 2 h, attack 9: 1 h, attack 10: 0 h, attack 11: 0 h, attack 12: 0 h, attack 13: 0 h, attack 14: 8 h.
<!-- /janus:batadal -->

The replay detector finds the concealment in test attacks 12 and 13 directly, and the never-seen-state detector finds the pump PU3 activation in attacks 10 and 11 in their first hour.

### Cross-layer detection on the gas pipeline

<!-- janus:gas -->
| Attack class | Network-layer recall | Process-layer recall |
|---|---|---|
| Reconnaissance (Recon) | 1.000 | 0.000 |
| Malicious function code injection (MFCI) | 1.000 | 0.005 |
| Denial of service (DoS) | 0.389 | 0.000 |
| Naive malicious response injection (NMRI) | 0.000 | 0.453 |
| Complex malicious response injection (CMRI) | 0.005 | 0.581 |
| Malicious state command injection (MSCI) | 0.003 | 0.182 |
| Malicious parameter command injection (MPCI) | 0.004 | 0.405 |

With either layer flagging, held-out binary detection reaches recall 0.625 at precision 0.690 (F1 0.656). The 82,389 held-out transactions produce 3,837 alerts and 453 incidents, 173 of them with alerts from both layers.
<!-- /janus:gas -->

The two layers catch different attack classes: the network fields expose reconnaissance and function-code injection, the process fields expose response and command injection. Neither layer covers the attack set alone, and that split is why JANUS fuses them.

### Investigation agents

<!-- janus:agents -->
Over the 7 BATADAL test attacks, the investigation agent named an asset the attack touched in 100% of cases, and 100% of the 125 claims across all three agents cited evidence that exists in the store.

| Attack | Incident | Assets the agent named | Assets the attack touched |
|---|---|---|---|
| 8 | `I-feee54560f` | PU4, T3 | PU4, PU5, T3 |
| 9 | `I-a87f7eae69` | T2, V2 | T2, V2 |
| 10 | `I-46b9cd0365` | PU2, PU3, T1 | PU1, PU2, PU3, T1 |
| 11 | `I-3df7df2200` | PU1, PU2, PU3, T1 | PU1, PU2, PU3, T1 |
| 12 | `I-0b8633097c` | T2, V2 | T2, V2 |
| 13 | `I-f9b4999159` | PU10, PU11, T5, T7 | PU10, PU11, T7 |
| 14 | `I-304ac0cc61` | PU6, PU7, T4 | PU6, PU7, T4, T6 |
<!-- /janus:agents -->

### Red-team campaign

<!-- janus:redteam -->
The systematic planner ran 198 attacks and completed 54 of 54 actions on the attack surface. 36 actions harm the process. Each harmful action was repeated under every concealment level against the same simulated week, so only the data SCADA reports changes between tests.

| Concealment | Harmful attacks | Detected during the attack | Missed | Median hours to first alarm |
|---|---|---|---|---|
| No concealment | 36 | 36 | 0 | 3 |
| Replay of the zone's level and pump readings | 36 | 36 | 0 | 1 |
| Same replay with added noise | 36 | 36 | 0 | 1 |
| Replay of every reading in the zone, pressures included | 36 | 36 | 0 | 1 |
| Replay of every reading in the plant from the SCADA server | 36 | 14 | 22 | 37 |

JANUS missed 22 harmful actions under some concealment: `PU1-force_off`, `PU2-thresholds-drain`, `L_T1-spoof_high`, `V2-thresholds-drain`, `V2-thresholds-overflow`, `PU5-thresholds-overflow`, `PU5-force_on`, `L_T3-spoof_low`, `L_T3-spoof_high`, `PU6-thresholds-overflow`, `PU7-thresholds-overflow`, `PU7-force_on`, `PU8-force_on`, `PU8-force_off`, `PU10-force_on`, `PU11-thresholds-overflow`, `PU11-force_on`, `L_T4-spoof_low`, `L_T4-spoof_high`, `L_T5-spoof_low`, `L_T7-spoof_low`, `L_T7-spoof_high`.

The highest anomaly score during each attack, divided by the alarm threshold, shows how firmly JANUS sees the attack. Under plant-wide replay the ratio runs from 0.89 to 1.07 (median 1.00); under the other levels its median runs from 6.4 to 14.8. Plant-wide replays sit at the threshold, so whether each one lands in the detected or the missed column turns on small numerical differences, and another machine splits that row differently. Process data alone does not reliably catch plant-wide replay.

Measured on Windows 11 with Python 3.12.10, WNTR 1.5.0 and scikit-learn 1.10.0; the blue team's alarm threshold was 3.74. Hydraulic and gradient-boosting numerics differ slightly between platforms, which moves attacks whose peak score sits near the threshold between the detected and missed columns.
<!-- /janus:redteam -->

### What the campaign shows

Replaying readings inside one zone leaves those readings disagreeing with the rest of the plant, and that disagreement is what the residual model looks for. Replaying every reading in the plant from the SCADA server removes the disagreement: the process data JANUS sees is a normal week, so a plant-wide replay that hides an attack's physical effect can only be caught outside the SCADA data stream. Three controls cover that path:

- the honeypot, which raises an alert when the attacker probes or commands a decoy controller;
- network monitoring of the SCADA server's and engineering workstation's commands to the PLCs, where JANUS's Modbus rules flag new pairs and unusual function codes;
- an independent measurement path, such as pressure loggers that report outside the SCADA server, so replayed values can be checked against readings the attacker does not control.

![Red-team campaign: a falsified T3 level hidden by plant-wide replay, missed by JANUS](docs/redteam-missed.png)

## Quick start

JANUS needs Python 3.11 or newer.

**Windows (Command Prompt)**

```
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
mkdir data\raw\batadal data\raw\gas
curl -fsSL -o data\raw\batadal\BATADAL_dataset03.csv https://www.batadal.net/data/BATADAL_dataset03.csv
curl -fsSL -o data\raw\batadal\BATADAL_dataset04.csv https://www.batadal.net/data/BATADAL_dataset04.csv
curl -fsSL -o data\raw\batadal\BATADAL_test_dataset.zip https://www.batadal.net/data/BATADAL_test_dataset.zip
curl -fsSL -o data\raw\batadal\CTOWN.INP https://www.batadal.net/data/CTOWN.INP
tar -xf data\raw\batadal\BATADAL_test_dataset.zip -C data\raw\batadal
curl -fsSL -o data\raw\gas\IanArffDataset.arff http://www.ece.uah.edu/~thm0009/icsdatasets/IanArffDataset.arff
```

**Linux and macOS**

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
scripts/fetch_data.sh
```

**Then, on either system**

```
python -m janus build                       # fit detectors, fill the evidence store, write metrics
python -m janus incidents --dataset batadal:test
set OPENAI_API_KEY=...                      # Linux and macOS: export OPENAI_API_KEY=...
python -m janus investigate I-feee54560f    # triage, investigation and explanation of attack 8
python -m janus eval-agents                 # the agents on all seven BATADAL test attacks
python -m janus demo                        # live attack view in demo/janus_live.html
python -m janus redteam                     # red-team campaign, results and video page
python -m janus honeypot demo               # decoy PLCs, scripted probe, honeypot incident
python -m janus report                      # rebuild the README result tables
pytest -q
```

`pip install -e .` also installs a `janus` command, so `janus build` works in place of `python -m janus build`.

## Command reference

| Command | What it does |
|---|---|
| `build` | Fits the BATADAL and gas pipeline detectors, fills the evidence store, writes `eval/results/metrics.json` |
| `incidents [--dataset D] [--limit N]` | Lists incidents ranked by score |
| `investigate ID [--force]` | Runs triage, investigation and explanation on one incident; saves the report to `demo/reports/` |
| `eval-agents` | Runs the agents on the top incident of each BATADAL test attack; writes `eval/results/agents_test.json` |
| `pcap BASELINE SUSPECT` | Learns normal Modbus/TCP behavior from one capture and flags departures in another |
| `demo` | Writes the live attack view to `demo/janus_live.html` |
| `redteam [--planner systematic\|llm] [--video] [--browser PATH] [--retrain]` | Runs the red-team campaign; writes `eval/results/redteam.json`, `demo/campaign.json` and `demo/janus_redteam.html` |
| `honeypot serve [--host H] [--port P]` | Runs the decoy PLCs until stopped; logs to `data/processed/honeypot.jsonl` |
| `honeypot probe [--port P]` | Sends the scripted probe to a honeypot on this machine |
| `honeypot ingest` | Turns the honeypot log into records, alerts and incidents |
| `honeypot demo` | Starts the decoys, probes them, ingests the log and lists the incident |
| `report` | Rebuilds the README result tables from `eval/results/` |
| `models [--role R]` | Lists the model IDs the role's endpoint serves |

## Configuration

`config.yaml` sets the endpoint, model and key variable for each agent role: `triage`, `investigate`, `explain` and `redteam`.

```yaml
agents:
  investigate:
    model: gpt-6.1-terra
    base_url: null            # null means api.openai.com
    api_key_env: OPENAI_API_KEY
    reasoning_effort: none    # gpt-6.1-terra accepts tool calls on /v1/chat/completions only with "none"
    max_tool_rounds: 10
```

For a local model on a DGX Spark, set `base_url` to its server (for example `http://<spark-host>:8000/v1` for vLLM or `http://<spark-host>:11434/v1` for Ollama), set `model` to the served model name, and delete the `reasoning_effort` line if the server rejects the parameter. Running every role locally keeps plant data on site. `python -m janus models --role investigate` lists the model IDs an endpoint serves.

## Reproducibility

```mermaid
flowchart LR
  B["janus build"] --> M[("eval/results/metrics.json")]
  E["janus eval-agents"] --> A[("eval/results/agents_test.json")]
  R["janus redteam"] --> T[("eval/results/redteam.json")]
  M & A & T --> P["janus report"]
  P --> RM["README result tables"]
```

- Every expensive computation runs once into a result file, and `janus report` only renders from those files. `eval/results/manifest.json` records the build time, the Python version and a hash of every input file; `redteam.json` records the platform, the WNTR and scikit-learn versions and the blue team's threshold.
- Detector settings are tuned on BATADAL training set 2 and the test set is scored once. The simulation blue team's threshold comes from attack-free weeks only.
- Seeds are fixed: the gas pipeline split follows capture order, the residual model and classifiers use seed 0, and each red-team action has its own seed.
- Ground-truth labels never enter the evidence store, so the agents' accuracy is measured against labels they cannot read.
- Hydraulic and gradient-boosting numerics differ slightly between platforms. Attacks whose peak anomaly score sits near the alarm threshold, which in the red-team campaign means the plant-wide replays, can land on either side of it on another machine; each result file names the platform that produced it.

## Repository layout

```
janus/
  data/              BATADAL and gas pipeline loaders, BATADAL attack windows
  assets.py          C-Town zones and controller rules from CTOWN.INP
  network.py         C-Town schematic parsed from CTOWN.INP
  detect/            process, gas pipeline and Modbus/TCP detectors
  fusion.py          alerts to incidents
  store.py           evidence store
  agents/            tools, prompts, model routing, citation check, agent loop
  knowledge.py       MITRE ATT&CK for ICS techniques and plant context
  redteam/           attack surface, hydraulic simulation, blue team, campaign, video page
  honeypot/          decoy PLC server, scripted probe, log ingestion
  demo.py            live attack view
  report.py          README result tables
  pipeline.py        the build step
eval/results/        stored metrics and manifests
docs/                design document and screenshots
scripts/             dataset download
tests/               unit and integration tests
config.yaml          agent model routing
```

## Current reach of the design

The full design connects JANUS to Malcolm as the shared capture-and-search layer and to ZenithVector as the vector store for telemetry, logs and documents. In the current build the SQLite evidence store stands in for both behind the same read-only tool interface, so the agents do not change when the services are connected. The HAI dataset and the hackathon testbed captures are the next sources for the process and network detectors.

## Glossary

| Term | Meaning |
|---|---|
| ICS / OT | Industrial control system / operational technology: the computers and networks that run physical processes |
| PLC | Programmable logic controller: the field computer that reads sensors and drives pumps and valves |
| SCADA | Supervisory control and data acquisition: the servers that poll PLCs and present the plant to operators |
| HMI | Human-machine interface: the operator's screen |
| Historian | The database that stores the plant's readings over time |
| Engineering workstation | The computer used to program PLCs |
| Modbus/TCP | The request-response protocol PLCs and SCADA servers use; a request names a unit ID and a function code |
| Unit ID | The address of a device behind a Modbus/TCP endpoint |
| Function code | The Modbus operation: 3 reads holding registers, 6 writes one register, 43 reads device identification |
| Replay attack | Sending recorded sensor readings to SCADA so the operator sees normal values while the process is attacked |
| Honeypot | A decoy system no legitimate user or process contacts, so every contact with it is an alert |
| Decoy PLC | A honeypot that answers like a controller |
| EPANET / WNTR | EPANET is the US EPA's hydraulic model format and solver for water distribution networks; WNTR is a Python package from Sandia National Laboratories and the US EPA that runs EPANET models |
| MITRE ATT&CK for ICS | A public catalogue of attacker techniques against industrial control systems, with IDs such as T0856 |
| Residual | The difference between a sensor's reading and the value the other sensors predict for it |
| BATADAL S score | The competition score combining time to detection (S_TTD) and classification performance (S_CM) |
| Red team / blue team | The attacker side and the defender side of an exercise; running both against the same plant is a purple-team exercise |
| Concealment level | How much of the plant's reported data the red-team agent replays to hide an attack |

## References

- R. Taormina, S. Galelli, N. O. Tippenhauer, E. Salomons, A. Ostfeld, D. G. Eliades et al., "Battle of the Attack Detection Algorithms: Disclosing cyber attacks on water distribution networks," *Journal of Water Resources Planning and Management*, vol. 144, no. 8, 04018048, 2018. https://doi.org/10.1061/(ASCE)WR.1943-5452.0000969
- T. Morris and W. Gao, "Industrial Control System Traffic Data Sets for Intrusion Detection Research," in *Critical Infrastructure Protection VIII*, Springer, 2014, pp. 65-78. https://doi.org/10.1007/978-3-662-45355-1_5
- I. P. Turnipseed, "A New SCADA Dataset for Intrusion Detection System Research," M.S. thesis, Mississippi State University, 2015. https://scholarsjunction.msstate.edu/td/209
- K. A. Klise, R. Murray and T. Haxton, "An Overview of the Water Network Tool for Resilience (WNTR)," *1st International WDSA/CCWI Joint Conference*, Kingston, Ontario, Canada, 2018. https://www.osti.gov/biblio/1513660
- MITRE ATT&CK for ICS. https://attack.mitre.org/techniques/ics/
