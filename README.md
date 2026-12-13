# AeroSec — a segmented airport IT/OT security lab with an autonomous SOC

AeroSec is a five-zone airport network emulated on a single laptop (GNS3 + VMware), defended by a complete open-source SOC.
It was built during a summer internship at **OACA** (Office de l'Aviation Civile et des Aéroports, Tunisia) for the
TEK-UP engineering degree in cybersecurity. The lab runs a realistic attack against a deliberately vulnerable portal,
detects it, opens cases automatically, and blocks the attacker with a guard-railed, LLM-assisted SOAR pipeline.

> **Lab use only.** The DMZ portal is intentionally vulnerable (SQL injection, weak admin password). Do not expose it to a real network.

## Demo video

[`demo/AeroSec-Demo-Recording.mp4`](demo/AeroSec-Demo-Recording.mp4) — about 5½ minutes: segmentation proof, SOC dashboards,
the attack chain, detection and MITRE mapping, TheHive cases and the Shuffle SOAR workflow.
(Re-encoded from the original 326 MB recording to stay under GitHub's file-size limit.)
The step-by-step script used for the recording is in [`docs/AeroSec-Demo-Recording-Steps.md`](docs/AeroSec-Demo-Recording-Steps.md).

## Architecture

![AeroSec topology](report/img/diag3_topo.png)

| Zone | Subnet | Main host | Role |
|---|---|---|---|
| Landside | 10.10.10.0/24 | Kali attacker | Public / untrusted side; the attack starts here |
| DMZ | 10.10.20.0/24 | Flask portal | Public web app, intentionally vulnerable |
| Airside | 10.10.30.0/24 | Airside-PC | Restricted operations (OT-like) |
| Admin | 10.10.40.0/24 | DC01 (Windows Server 2022) | Active Directory |
| SOC | 10.10.50.0/24 | Kali SOC | Wazuh, TheHive, Cortex, Shuffle |

A VyOS L3 switch (SW1) is the segmentation firewall with a default-deny forward policy; pfSense + Snort protects the perimeter.
Landside→DMZ traffic is routed by SW1 and never crosses pfSense, so real enforcement happens on the DMZ host itself (Wazuh active-response).

## SOC and SOAR pipeline

Wazuh 4.9.2 (SIEM, custom decoders and rules mapped to MITRE ATT&CK) → TheHive 5.2 (cases) and Shuffle (SOAR).
For each alert of level 10 or higher, Shuffle enriches the source IP (AbuseIPDB), asks an LLM for a triage verdict,
applies guard rails (global kill-switch, RFC1918 rule, threat-intel override, confidence threshold) and, when it decides to block,
updates a pfSense alias and triggers a Wazuh `firewall-drop` on the DMZ agent. The case is tagged `SOAR:blocked` or `SOAR:monitored`.

Results from the recorded campaign: 15,156 alerts collected, of which 23 SQL-injection (rule 100210, T1190) and 52 brute-force (rule 100230, T1110) detections;
a verified live block of the attacker at 0.95 LLM confidence, with the SOC's own address protected by the RFC1918 rail.

![Shuffle execution](screenshots/16_shuffle_execution_finished.png)

## Repository layout

| Path | Contents |
|---|---|
| `report/` | OACA internship report — LaTeX sources and PDFs, English and French ([build notes](report/README.md)) |
| `docs/AeroSec-Complete-Project-Guide.md` | Full build guide: every command, every fix, every gotcha |
| `docs/AeroSec-Demo-Recording-Steps.md` | Verified script for recording the demo |
| `docs/AeroSec-Session-Handoff-v2.md` | Last working-state handoff |
| `docs/AeroSec-Architecture.html` | Architecture overview page |
| `docs/archive/` | Earlier versions of the runbook and handoff |
| `screenshots/` | 18 screenshots from the recording, with a [captions and placement table](screenshots/00_captions_and_placement.md) |
| `demo/` | Demo recording |

## About the redactions

The documents in `docs/` are public copies: API keys (Groq, AbuseIPDB, TheHive) and the lab's custom passwords are replaced by `<PLACEHOLDERS>`.
Vendor defaults and the portal's deliberately weak login are left in because they are part of the lab design. Set your own values when rebuilding.
