# AeroSec — Report Screenshots

18 screenshots extracted from the demo recording (`Recording_2026-11-06`, 1916×936, full resolution). Each row below gives the filename, what it shows, and where it fits in the OACA internship report.

| # | File | What it shows | Suggested report section |
|---|------|---------------|--------------------------|
| 01 | `01_segmentation_SW1_firewall_forward-filter.png` | SW1 (VyOS) `show firewall ipv4 forward filter` — the full default-deny zone matrix (rules 10, 100, 150, 160, 170, 200, 210, 300) | Ch. 4 — Segmentation policy (Tables 3–4) |
| 02 | `02_segmentation_ping_admin-zone_blocked.png` | Ping from a zone to the Admin zone returning 100% packet loss — segmentation enforced | Ch. 4 — Segmentation policy |
| 03 | `03_landside-to-dmz_allowed_http200.png` | Attacker (Landside) → DMZ portal returns HTTP 200 — the one permitted inbound path | Ch. 4 — Segmentation policy |
| 04 | `04_wazuh_overview_dashboard.png` | Wazuh Overview — agents summary + severity counts + modules (FIM, MITRE ATT&CK, etc.) | Ch. 5 — Telemetry pipeline |
| 05 | `05_wazuh_agents_active.png` | Wazuh Agents — DC01 (001) and dmz-portal (002) both Active | Ch. 5 — Telemetry pipeline |
| 06 | `06_shuffle_workflow_editor.png` | Shuffle workflow `AeroSec-Alert-Triage-v1` — webhook → extract → triage → response | Ch. 6 — SOAR pipeline |
| 07 | `07_wazuh_threat-hunting_dashboard.png` | Wazuh Threat Hunting — alert totals + Top-10 MITRE ATT&CK breakdown | Ch. 5 / Ch. 6 — Triage |
| 08 | `08_attack_nmap_scan.png` | Attacker: nmap reconnaissance of the portal (A1) | Ch. 6 — Attack Phase 1 (A1 recon) |
| 09 | `09_attack_sqli_union_exfiltration.png` | Attacker: SQL-injection UNION SELECT exfiltrating the 5 bcrypt password hashes (A2) | Ch. 6 — Attack Phase 1 (A2 SQLi) |
| 10 | `10_wazuh_detect_sqli_rule100210.png` | Wazuh detecting the SQLi — rule 100210, level 12, T1190, agent dmz-portal | Ch. 6 — Detection & triage |
| 11 | `11_attack_john_crack_bcrypt.png` | Attacker: John the Ripper cracking the weak admin bcrypt hash (A3) | Ch. 6 — Attack Phase 1 (A3 crack) |
| 12 | `12_wazuh_detect_bruteforce_rule100230.png` | Wazuh detecting the brute force — rule 100230, level 10, "Failed admin login from 10.10.10.100" | Ch. 6 — Detection & triage |
| 13 | `13_wazuh_mitre-attack_dashboard.png` | Wazuh MITRE ATT&CK dashboard — top tactics, attacks by technique, techniques by agent | Ch. 5 / Ch. 7 — MITRE coverage |
| 14 | `14_wazuh_mitre-attack_events-table.png` | Wazuh MITRE events table — per-event tactic mapping (SQLi→Initial Access T1190, brute force→Credential Access) | Ch. 5 / Ch. 7 — MITRE coverage |
| 15 | `15_thehive_alerts_sqli.png` | TheHive — auto-created alerts (rule:100210, mitre:T1190, agent:dmz-portal), severity High, with observables | Ch. 6 — Case management |
| 16 | `16_shuffle_execution_finished.png` | Shuffle execution FINISHED — the `$exec` payload (srcip 10.10.10.100, rule 100210, level 12, dmz-portal) | Ch. 6 — SOAR pipeline |
| 17 | `17_shuffle_abuseipdb_enrichment.png` | Shuffle execution — Extract srcip + AbuseIPDB enrichment node output | Ch. 6 — SOAR pipeline |
| 18 | `18_soc_docker_container-stack.png` | SOC Docker stack — Wazuh + TheHive + Shuffle containers (healthy) | Ch. 4 — Laboratory environment |

## Notes
- Numbering is the suggested narrative order (architecture → detection → attack → response), not the order they appear in the video.
- All images are clean full-resolution frames with no overlays.
- This recording (6 Nov) captures the detection + triage + SOAR-pipeline-executing flow. If you later record a take that shows the **final auto-block proof** (attacker `curl` timing out + TheHive `SOAR:blocked` tag), add those two frames as the closing evidence of Ch. 6.
