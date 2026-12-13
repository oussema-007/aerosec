> **Public copy — secrets redacted.** API keys and lab passwords have been replaced with `<PLACEHOLDERS>`. Vendor defaults (e.g. `kali/kali`, `pfsense`, Wazuh docker defaults) and the deliberately weak portal login `admin/admin123` are kept because they are part of the lab design. Set your own values when rebuilding.

# AeroSec — Full Demonstration Runbook

**Purpose:** a complete, ordered script to record a walkthrough video that covers the *entire* project — architecture, segmentation, detection, the Phase-1 attack chain, SOC triage, case management, and the automated SOAR response — ending with the "money shot" (an attack that gets detected, assessed by an LLM, and blocked automatically).

**How to use it:** keep this open on a second screen. Each segment has **Say** (talking points), **Do** (commands / clicks), **Show** (what to point the camera at), and **Expect** (the result that proves it worked). Exact, tested commands live in your master guide — section references (e.g. §14.4) point you there so you don't retype from memory.

**Timing:** ~40–55 min of raw content. Record in segments (Parts 1–9 below are natural cut points); a tight edit lands at 15–25 min. Record **Part 0 off-camera** — it's prep.

> Tip: you can drop this into the master guide as a new **Part 17 — Demonstration Runbook** so everything stays consolidated.

---

## PART 0 — Before you hit record (pre-flight checklist)

**This is the part that saves the demo.** Every item below is a failure mode you've already hit. Walk the whole list before recording.

### 0.1 Bring the environment up (correct order)
- [ ] Host has enough free RAM; close heavy apps. SOC VM at ~10 GB.
- [ ] Start GNS3 topology → pfSense → SW1/routers → DC01 → DMZ portal → Kali attacker → Kali SOC.
- [ ] **Free port 1514 before the Wazuh manager starts:** `docker stop tenzir-node` (it squats 1514 and the manager won't start).
- [ ] **Cortex must stay STOPPED** (`docker compose stop cortex`) — left running it pins CPU and freezes the SOC VM.
- [ ] Confirm the 10 containers are up: **Wazuh** (manager, indexer, dashboard) + **TheHive** (thehive, cassandra, elasticsearch) + **Shuffle** (frontend, backend, orborus, opensearch). Cortex intentionally down.

### 0.2 Repair the two blocks that wipe on container restart
If the Wazuh manager container was rebuilt/restarted, **both of these are gone** and the chain dies silently:
- [ ] Re-inject the `<integration>` block for `custom-w2thive.py` into `ossec.conf` (method in **§16.11**) — without it `wazuh-integratord` doesn't run and **no alert reaches Shuffle**.
- [ ] Re-inject the `<active-response>` block (same wipe behavior) — without it **nothing gets blocked**.
- [ ] Restart the manager / integratord, then confirm: `wazuh-integratord` process is running.

### 0.3 Dependencies that must be alive for the chain to fire
- [ ] **TheHive is UP.** `custom-w2thive.py` does `sys.exit(1)` if the TheHive POST fails — that kills the script *before* the Shuffle POST, so the whole SOAR chain won't fire if TheHive is down.
- [ ] **Shuffle workflow `AeroSec-Alert-Triage-v1` is STARTED**, not just saved. A saved-but-not-started workflow returns **HTTP 400** on every webhook POST. Confirm webhook UUID `webhook_745bb9b9-8f98-4729-8b61-255557bb1b90`.
- [ ] **Outbound/NAT route** so AbuseIPDB / Groq / pfSense API are reachable: `ip route del default via 10.10.50.1` (let the NAT gateway win), keep the explicit `10.10.0.0/16` route for lab reachability.
- [ ] **Groq header fix in place:** request sends `User-Agent: curl/8.0` (otherwise Cloudflare error 1010 bot-blocks the container → 403).
- [ ] **pfSense REST API** reachable: package **v2.4.3**, **HTTP port 80** (443 is down after install), basic auth.
- [ ] **Snort** running on pfSense and syslog reaching the SOC.

### 0.4 Agents & dashboards
- [ ] Wazuh dashboard shows agents **000** (manager), **001** (DC01), **002** (portal) = **Active**.
- [ ] Open the tabs you'll screen-share: **Wazuh dashboard**, **TheHive**, **Shuffle** (workflow run view), and a terminal on the **attacker** + a terminal on the **portal**.

### 0.5 Start from a clean slate (so the block is visible, not pre-existing)
- [ ] Empty the pfSense `SOAR_blocked_ips` alias.
- [ ] Flush any leftover `iptables` DROP on the **portal** from a previous run: `iptables -L -n --line-numbers` → delete the DROP for `10.10.10.100`.
- [ ] Confirm the attacker can reach the portal **now**: from Kali attacker, `curl -s -o /dev/null -w "%{http_code}\n" http://10.10.20.100/` → **200**.

### 0.6 Smoke test, then reset
- [ ] Fire **one** controlled SQLi (the Part 7 trigger). Confirm the full chain completes end-to-end and the attacker gets blocked.
- [ ] **Then run the full reset (Appendix A)** so the real take starts clean. Don't record until the smoke test passes.

---

## PART 1 — Introduction & architecture  *(~3–4 min)*

**Say:** What AeroSec is — a portfolio-grade, five-zone *simulated airport* IT/OT network with a complete open-source SOC, built on GNS3 + VMware, aligned to MITRE ATT&CK, NIS2 and ICAO Annex 17. One sentence on why: airports are critical infrastructure where IT and OT converge, and you can't rehearse detection/response on live systems.

**Show:**
- The **GNS3 topology** (the five zones + perimeter).
- The **architecture diagram** (the HTML board / Figure 3 from the report).

**Say — the five zones (point to each):**
- **Landside** `10.10.10.0/24` — public/untrusted; the **Kali attacker** `10.10.10.100` lives here.
- **DMZ** `10.10.20.0/24` — the deliberately vulnerable **Flask portal** `10.10.20.100`.
- **Airside** `10.10.30.0/24` — restricted ops (the OT analogue), `10.10.30.100`.
- **Admin** `10.10.40.0/24` — **DC01** Windows AD `10.10.40.100`.
- **SOC** `10.10.50.0/24` — **Kali SOC** `10.10.50.100`: SIEM, cases, SOAR.
- **SW1** = VyOS L3 core doubling as the **segmentation firewall** (default-deny); **pfSense** fronts it with **Snort** IDS.

---

## PART 2 — Segmentation proof (default-deny zone firewall)  *(~4–5 min)*

**Goal:** prove the architecture actually enforces least privilege before you attack it.

**Do / Show / Expect:**
- From **Kali attacker** (Landside) → **DMZ portal** (the only path open to the public zone, rule 300):
  ```
  curl -s -o /dev/null -w "%{http_code}\n" http://10.10.20.100/      # Expect: 200 (allowed)
  ```
- From **Kali attacker** → **Admin DC** and → **Airside** (should be denied):
  ```
  ping -c 2 -W 2 10.10.40.100     # Expect: 100% loss (dropped)
  ping -c 2 -W 2 10.10.30.100     # Expect: 100% loss (dropped)
  ```
- From the **DMZ portal** → anywhere it shouldn't initiate (DMZ initiates *nothing* except agent traffic to SOC):
  ```
  ping -c 2 -W 2 10.10.40.100     # Expect: dropped  (a compromised web server can't pivot)
  ```
- From **Kali SOC** → any zone (SOC can reach everything):
  ```
  ping -c 2 10.10.40.100          # Expect: success
  ```
- On **SW1**, show the policy + default-deny:
  ```
  show firewall ipv4 forward filter        # point out default-action drop and the numbered rules
  ```

**Say:** Call out the key design consequence — **Landside→DMZ is routed by SW1 directly, never through pfSense**, so the perimeter firewall *can't* block an attack on the portal. That's why enforcement later happens **on the portal host itself**.

---

## PART 3 — Telemetry & detection baseline  *(~3 min)*

**Say:** Everything converges on one Wazuh manager in the SOC. Three sensor layers feed it.

**Show (Wazuh dashboard):**
- Agents **000/001/002** Active.
- Where telemetry comes from: **DC01** (Sysmon → agent 001), **portal** (Flask logs + real-time FIM on `uploads/` → agent 002), **Snort** on pfSense (syslog).
- The custom detection content exists and is **MITRE-tagged**: network rules **100100-series**, host rules **100200-series** (reference §13 for the host rules, §Snort section for the network rules).

---

## PART 4 — Attack Phase 1: the kill chain  *(~8–10 min)*

Run each stage from the **Kali attacker**, then switch to the **Wazuh dashboard** to show the matching alert. (Exact tested commands/scripts: **§14**.)

### A1 — Reconnaissance  (§14.3)
- **Do:** `nmap` scan of the portal (your §14.3 command).
- **Show:** baseline/recon alerts (**rule 100200**); if Snort catches the scan, **rule 100110** (ET SCAN → **T1046**).

### A2 — SQL-injection exfiltration  (§14.4, `sqli-manual.sh`)
- **Do:** run the UNION-based injection chain. Single-request illustration:
  ```
  curl -s "http://10.10.20.100/flights/search?origin=x%27%20UNION%20SELECT%20username,password_hash,role,%27-%27,%27-%27%20FROM%20users--%20-"
  ```
- **Show:** **rule 100210** fires (**T1190 Exploit Public-Facing Application**); then show the **exfiltrated data** — 5/5 usernames, 5/5 bcrypt hashes, booking refs, passport numbers. Drive home the data-breach impact of one unparameterized query.

### A3 — Credential compromise  (§14.5)
- **Do (offline crack):** `john --format=bcrypt --wordlist=passwords.txt users-hashes.txt`
  - **Expect:** `admin:admin123` cracked in **~9 s**; the four random 16-char passwords resist the wordlist.
  - **Say:** the lesson — *one* weak password compromises the set; strong ones hold.
- **Do (online brute force):** hydra against `/admin/login` (your §14.5 command). Single 401 illustration:
  ```
  curl -s -X POST -d "username=admin&password=wrongpass" http://10.10.20.100/admin/login -o /dev/null -w "HTTP %{http_code}\n"   # 401
  ```
  - **Show:** **rule 100230** fires (**T1110 Brute Force**).

### A4/A5 — Web shell & RCE  *(future work — don't run)*
- **Say:** authenticated web-shell upload (**rule 100220**, FIM on `uploads/`, **T1505.003**) and RCE are the next phase; the session cookie needed to start them is already captured. Optionally show that rule 100220 is primed on the upload path.

---

## PART 5 — SOC triage (Tier-1)  *(~3–4 min)*

**Say:** Triage isn't about seeing every event — it's about surfacing the few that matter.

**Show (Wazuh dashboard):**
- Total alert volume for the window, then **filter by rule level ≥ 10**.
- The **scorecard:** **15,156** total → **15,081** recon noise (100200) · **23** SQLi (100210) · **52** brute-force (100230). 75 actionable alerts out of 15k.
- The **MITRE ATT&CK** tags on the high-severity alerts (T1190, T1110).

---

## PART 6 — Case management (TheHive)  *(~2–3 min)*

**Show (TheHive):**
- Auto-created alerts/cases for the high-severity rules: **SQLi → High**, **brute-force → Medium**.
- Severity mapping from Wazuh and **sourceRef dedup** (repeat hits don't spawn duplicates).

**Say:** Cortex is deployed for enrichment but its analyzer execution is deferred (DinD limitation, §15.9) — enrichment is instead done **inside the SOAR workflow**, which is next.

---

## PART 7 — SOAR automated response  *(~6–8 min — the climax)*

**First: confirm you're in a clean state (Appendix A ran).** Attacker can reach the portal; pfSense alias empty; no leftover DROP.

**Do:** fire a **single SQLi** from the attacker (same request as A2).

**Narrate the chain live — switch between windows as each stage lights up:**
1. **Wazuh** — rule **100210** (level ≥ 10) fires.
2. **integratord → `custom-w2thive.py`** — dual-POST: TheHive alert **and** Shuffle webhook.
3. **Shuffle run view** — watch the single `execute_python` node:
   - extract `srcip` → **AbuseIPDB** enrichment →
   - **Groq LLM** (`openai/gpt-oss-120b`) returns verdict **block @ ~0.95** →
   - **decision logic** with safety rails: kill-switch · RFC1918 rail (with lab-attacker carve-out) · threat-intel override · confidence threshold.
4. **Enforcement (dual):**
   - **pfSense** `SOAR_blocked_ips` alias updated via REST API (central record).
   - **Wazuh active-response** `!firewall-drop` on **agent 002** → **`iptables` DROP on the DMZ portal** (the real block, since Landside→DMZ never hits pfSense).
5. **Proof — show all three:**
   - From attacker: `curl http://10.10.20.100/` → **times out** (blocked).
   - On the portal: `iptables -L -n --line-numbers` → the **DROP for 10.10.10.100** is present.
   - **TheHive** alert tagged **`SOAR:blocked`**.

**Then show the safety rail (don't skip this — it's what makes the automation trustworthy):**
- **Say:** the pipeline will never block internal management IPs. An alert sourced from the SOC (`10.10.50.100`) resolves to `should_block=false` via the RFC1918 rail — so the automation can't take out your own management plane while still blocking the external attacker.

**Say (close the loop):** detected → enriched → assessed by an LLM → decided under guardrails → neutralized, with **zero human intervention**.

---

## PART 8 — Standards alignment & recap  *(~2–3 min)*

**Say / Show:**
- **MITRE ATT&CK** coverage demonstrated today: **T1046** (discovery), **T1190** (exploit public-facing app), **T1110** (brute force), with **T1505.003**/**T1554** primed for Phase 2.
- **NIS2:** segmentation (risk management), centralized detection, incident handling + automated response, and end-to-end validation.
- **ICAO Annex 17:** protection of critical aviation systems.
- Recap the arc: segmented network → full detection → real attack → triage → cases → automatic response.

---

## PART 9 — Future work (outro)  *(~1–2 min)*

**Say:**
- **Attack Phase 2:** authenticated web-shell upload (via the captured session) + RCE against the portal.
- **Blocked Airside pivot:** attempt lateral movement toward Airside and show segmentation **stops it**.
- **AD Pass-the-Hash** scenario against DC01 (`svc_airport`), Sysmon-based detection.
- **Enrichment maturity** (restore Cortex analyzers) and **infrastructure-as-code** for one-command rebuilds.

---

## APPENDIX A — Reset between takes

Run this to return to a clean pre-attack state for another take of Part 7:

1. **pfSense:** clear the `SOAR_blocked_ips` alias (UI, or a REST `PATCH` setting it empty), then apply.
2. **Portal:** remove the active-response DROP so the attacker is reachable again:
   ```
   iptables -L -n --line-numbers        # find the DROP src 10.10.10.100
   iptables -D <chain> <line#>          # delete it (or flush the AR chain)
   ```
   *(If the active-response was configured with a timeout it auto-expires; otherwise delete it manually.)*
3. **Verify reachable:** from attacker, `curl -s -o /dev/null -w "%{http_code}\n" http://10.10.20.100/` → **200**.
4. **Dashboards:** either clear old alerts/cases or just filter by a fresh time window so the new run reads cleanly.
5. **Shuffle:** confirm the workflow is still **Started**.

---

## APPENDIX B — If it breaks on camera (symptom → fix)

| Symptom | Cause | Fix |
|---|---|---|
| Webhook returns **HTTP 400** | Workflow saved but not started | **Start** `AeroSec-Alert-Triage-v1` in Shuffle |
| Chain stops after the Wazuh alert | TheHive down → `custom-w2thive.py` `sys.exit(1)` before Shuffle POST | Start TheHive, retry |
| **No** alert reaches Shuffle | `<integration>` block missing from `ossec.conf` (wiped on restart) | Re-inject (§16.11), restart integratord |
| Alert reaches Shuffle but **nothing is blocked** | `<active-response>` block missing | Re-inject; confirm AR format `!firewall-drop`, srcip in `alert.data` |
| Groq returns **403** | Cloudflare 1010 bot block on default UA | Ensure `User-Agent: curl/8.0` header is sent |
| API calls fail (`Name or service not known` / no route) | Lab default route wins over NAT | `ip route del default via 10.10.50.1`; keep `10.10.0.0/16` route |
| Wazuh manager won't start / **1514 in use** | `tenzir-node` squats the port | `docker stop tenzir-node` |
| SOC VM freezing / OpenSearch crash-loop | Cortex running + RAM pressure | `docker compose stop cortex`; confirm 10-container set |
| pfSense API fails on **443** | 443 down after API package install | Use **HTTP port 80**, basic auth, v2.4.3 |

---

## APPENDIX C — Pre-demo command cheat-sheet (grouped)

```bash
# --- SOC prep ---
docker stop tenzir-node
docker compose stop cortex
docker ps        # expect 10: wazuh x3, thehive x3, shuffle x4
pgrep -a wazuh-integratord

# --- outbound/NAT (on SOC) ---
ip route del default via 10.10.50.1
ip route show       # confirm NAT default + explicit 10.10.0.0/16

# --- clean slate ---
# pfSense: empty SOAR_blocked_ips alias (UI/API) + apply
iptables -L -n --line-numbers      # on PORTAL: delete any DROP for 10.10.10.100

# --- reachability check (on ATTACKER) ---
curl -s -o /dev/null -w "%{http_code}\n" http://10.10.20.100/     # expect 200

# --- segmentation checks (ATTACKER) ---
ping -c2 -W2 10.10.40.100    # expect drop
ping -c2 -W2 10.10.30.100    # expect drop

# --- attack triggers ---
# A2/Part7 SQLi (single request):
curl -s "http://10.10.20.100/flights/search?origin=x%27%20UNION%20SELECT%20username,password_hash,role,%27-%27,%27-%27%20FROM%20users--%20-"
# A3 brute-force 401 (single):
curl -s -X POST -d "username=admin&password=wrongpass" http://10.10.20.100/admin/login -o /dev/null -w "HTTP %{http_code}\n"
# offline crack:
john --format=bcrypt --wordlist=passwords.txt users-hashes.txt

# --- block proof (ATTACKER then PORTAL) ---
curl -s -o /dev/null -w "%{http_code}\n" --max-time 5 http://10.10.20.100/   # expect timeout
# on PORTAL:
iptables -L -n --line-numbers      # expect DROP src 10.10.10.100
```

*Full, tested commands for recon (§14.3), the SQLi exfil script `sqli-manual.sh` (§14.4), hydra (§14.5), and the `ossec.conf` re-inject method (§16.11) are in the master guide.*
