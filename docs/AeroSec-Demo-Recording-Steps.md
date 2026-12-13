> **Public copy — secrets redacted.** API keys and lab passwords have been replaced with `<PLACEHOLDERS>`. Vendor defaults (e.g. `kali/kali`, `pfsense`, Wazuh docker defaults) and the deliberately weak portal login `admin/admin123` are kept because they are part of the lab design. Set your own values when rebuilding.

# AeroSec — Demo Recording Script (SOAR Auto-Response)

> **Purpose:** camera-ready walkthrough of the AeroSec SOC: segmentation → attack → detection → triage → **autonomous SOAR auto-block** → **RFC1918 safety-rail control**.
> Every command below was verified working on 2026-11-09. Do a full dry-run once before recording for real.
>
> **Current verified config (do not "fix" these — they are correct):**
> - Shuffle webhook UUID: `webhook_745bb9b9-8f98-4729-8b61-255557bb1b90`
> - Wazuh `<integration>` block: **level 10** (feeds TheHive + Shuffle)
> - Wazuh `<active-response>` block: **level 16** → `firewall-drop` **never auto-fires on rule matches**; the SOAR pipeline's Wazuh-API call is the **sole enforcer** (this is what makes the RFC1918 safety rail real)
> - Groq node `max_tokens`: **1024**; TheHive tagging: `POST /api/v1/query` + `PATCH /api/alert/{id}`

---

## 0. Hosts, credentials, access (reference)

| Role | Address | Access |
|---|---|---|
| Kali **SOC** (Wazuh/TheHive/Shuffle, this box) | `10.10.50.100` | local; `sudo` password `kali` |
| Kali **Attacker** (Landside) | `10.10.10.100` | `ssh kali-attacker@10.10.10.100` pw `kali` |
| DMZ **Portal** (Flask, Wazuh agent 002) | `10.10.20.100` | `ssh -t aerosec@10.10.20.100` pw `<LAB_SERVICE_PASSWORD>` |
| **pfSense** REST API | `10.10.0.10` | `admin:pfsense` over **HTTP :80** |
| **Wazuh Manager API** | `:55000` | `wazuh-wui : MyS3cr37P450r.*-` |
| **TheHive** UI/API | `http://10.10.50.100:9000` | UI `admin@aerosec.local:<LAB_SERVICE_PASSWORD>` · API key `<THEHIVE_API_KEY>` |
| **Shuffle** UI | `http://10.10.50.100:3001` | `admin@aerosec.local : <LAB_SERVICE_PASSWORD>` |
| **Wazuh** dashboard | `https://10.10.50.100` (`:443`) | `admin : SecretPassword` |

**Suggested camera layout:** four panes — (1) SOC terminal, (2) Attacker terminal (`ssh kali-attacker@10.10.10.100`), (3) a browser for Wazuh/TheHive/Shuffle UIs, (4) a Portal terminal (`ssh -t aerosec@10.10.20.100`) for the enforcement proofs.

---

## 1. PRE-FLIGHT (off camera, ~10 min before recording)

Run on the **SOC**. All `sudo docker …` will prompt for the `kali` password once.

```bash
# 1. Port 1514 must be free for the Wazuh manager
sudo docker stop tenzir-node 2>/dev/null

# 2. Containers: expect 10 core (3 Wazuh + 3 TheHive[Cortex stopped] + 4 Shuffle)
sudo docker ps --format '{{.Names}}\t{{.Status}}' | sort
sudo docker ps --format '{{.Names}}' | grep -c thehive-cortex   # EXPECT 0 (Cortex stopped)

# 3. Agents 000/001/002 all active
TOKEN=$(curl -sk -u wazuh-wui:'MyS3cr37P450r.*-' -X POST "https://10.10.50.100:55000/security/user/authenticate?raw=true")
curl -sk -H "Authorization: Bearer $TOKEN" "https://10.10.50.100:55000/agents?select=id,name,status" \
  | python3 -c "import sys,json;[print(a['id'],a['name'],a['status']) for a in json.load(sys.stdin)['data']['affected_items']]"
# EXPECT: 000 active, 001 active (DC01 may be disconnected — OK), 002 dmz-portal active  ← 002 MUST be active

# 4. integration + active-response blocks present, integratord running
MX=single-node-wazuh.manager-1
sudo docker exec $MX grep -c custom-w2thive /var/ossec/etc/ossec.conf                 # EXPECT 1
sudo docker exec $MX grep -c '<command>firewall-drop</command>' /var/ossec/etc/ossec.conf  # EXPECT 1
sudo docker exec $MX /var/ossec/bin/wazuh-control status | grep integratord           # EXPECT running
# If count is 0 / integratord down, see §6 "integratord down" recovery.

# 5. Outbound (DNS fix): Groq + AbuseIPDB reachable
cat /etc/resolv.conf   # should be 8.8.8.8 / 1.1.1.1 ; if not: printf 'nameserver 8.8.8.8\nnameserver 1.1.1.1\n' | sudo tee /etc/resolv.conf
curl -s -o /dev/null -w "Groq %{http_code}\n" --max-time 10 https://api.groq.com

# 5b. Shuffle worker DNS — RE-APPLY AFTER EVERY REBOOT (orborus recreates the swarm
#     services with the stale VMware NAT resolver 192.168.13.2 → every Groq/AbuseIPDB
#     call inside the workflow fails → "LLM failed" → NO BLOCK, even though host curl works)
for s in shuffle-tools_1-2-0 shuffle-workers; do
  timeout 90 sudo docker service update --dns-add 8.8.8.8 --dns-add 1.1.1.1 --quiet "$s" >/dev/null && echo "$s updated"
done   # only these two; don't update http_1-4-0 (its rolling update hangs and isn't in the pipeline)
sleep 15
for c in $(sudo docker ps --format '{{.Names}}' | grep -E 'shuffle-tools|shuffle-workers'); do
  echo "$c -> $(sudo docker exec $c grep ExtServers /etc/resolv.conf)"   # EXPECT [1.1.1.1 8.8.8.8], NOT host(192.168.13.2)
done
T=$(sudo docker ps --format '{{.Names}}' | grep shuffle-tools | head -1)
sudo docker exec $T python3 -c "import requests;print('Groq from worker:',requests.get('https://api.groq.com',timeout=10).status_code)"   # EXPECT 200
# If "--dns-add" says the server is already present (no reboot since last fix) that's fine — the ExtServers check is what matters.

# 6. Webhook trigger is STARTED (proof = execution_id in the body, NOT just HTTP 200)
curl -s -X POST "http://10.10.50.100:5001/api/v1/hooks/webhook_745bb9b9-8f98-4729-8b61-255557bb1b90" \
  -H "Content-Type: application/json" \
  -d '{"wazuh":{"srcip":"10.10.50.100","rule_id":"100210","rule_level":"12","agent_name":"dmz-portal","timestamp":"t","rule_description":"preflight"},"source_ref":"preflight-noop"}'
# EXPECT: {"success": true, "execution_id": "..."}   ← if no execution_id, Start the workflow in Shuffle UI (§6)
```

Then run the **RESET** (§5) so you start every take from a clean baseline.

> **Smoke test (optional):** do one full §4 run end-to-end off-camera and confirm all 5 proofs, then §5 reset. If the smoke test is green, the live take will be too.

---

## 2. RECORDING — Act I: Architecture & Segmentation (default-deny)

**Scene 1 — Architecture intro** · *Camera: topology diagram / GNS3 canvas.*
- Narrate the five zones + uplink: **Landside** (attacker `10.10.10.0/24`) → **DMZ** (portal `10.10.20.0/24`) → **Airside** `10.10.30.0/24` → **Admin/DC** `10.10.40.0/24` → **SOC** (Wazuh+SOAR `10.10.50.0/24`); perimeter **pfSense** + **SW1** L3 firewall enforcing a default-deny zone matrix.
- One line: *"Landside→DMZ is the only permitted inbound path; everything else is denied by default."*

**Scene 2 — Segmentation proof (default-deny)** · *Camera: Attacker terminal (`10.10.10.100`).*
```bash
# ALLOWED: Landside → DMZ portal
curl -s -o /dev/null -w "attacker -> DMZ portal : HTTP %{http_code}\n" --max-time 5 http://10.10.20.100/
# DENIED by SW1 default-deny: Landside → SOC / Admin / Airside
for ip in 10.10.50.100 10.10.40.100 10.10.30.100; do
  ping -c1 -W2 $ip >/dev/null 2>&1 && echo "attacker -> $ip : REACHABLE" || echo "attacker -> $ip : BLOCKED"
done
```
**Expected on camera:**
```
attacker -> DMZ portal : HTTP 200
attacker -> 10.10.50.100 : BLOCKED
attacker -> 10.10.40.100 : BLOCKED
attacker -> 10.10.30.100 : BLOCKED
```
Point: *"The attacker can only talk to the DMZ portal. The SOC, Admin, and Airside zones are invisible to it."*

---

## 3. RECORDING — Act II: Attack → Detection → Triage

**Scene 3 — The attack** · *Camera: Attacker terminal.*
```bash
# Recon (fingerprint the web app)
whatweb http://10.10.20.100/
# SQL injection (the signature attack — trips Wazuh rule 100210, MITRE T1190)
curl -s "http://10.10.20.100/flights/search?origin=TUN'%20OR%201=1--" | head
# (Optional) brute force the weak admin login (trips rule 100230, MITRE T1110)
for p in admin123 password letmein; do
  curl -s -o /dev/null -w "try $p -> %{http_code}\n" \
    -d "username=admin&password=$p" http://10.10.20.100/admin/login
done
```
Point: *"A deliberately vulnerable Flask portal — classic SQLi and weak-auth brute force."*

**Scene 4 — Detection in Wazuh** · *Camera: Browser → `https://10.10.50.100` (admin / SecretPassword).*
- Go to **Threat Hunting / Discover**, filter `rule.id:100210` (SQLi) and `rule.id:100230` (brute force).
- Open one SQLi alert: show **level 12**, **MITRE T1190** (Initial Access / Exploit Public-Facing Application), `data.srcip = 10.10.10.100`, the decoded URL, agent `dmz-portal`.
- *"Host-layer detection on the portal via Wazuh agent 002 — every request decoded, rule-matched, MITRE-tagged in real time."*

**Scene 5 — TheHive triage** · *Camera: Browser → `http://10.10.50.100:9000`.*
- **Alerts** list → open the newest `[Wazuh Rule 100210] … SQL injection …`.
- Show auto-created fields: **severity High**, **observables** (the `srcip` IP marked IOC + the request path), tags `rule:100210`, `mitre:T1190`.
- *"Wazuh auto-forwards every level-≥10 alert into TheHive as a case-ready alert with observables — zero analyst clicks."*

---

## 4. RECORDING — Act III: The SOAR Auto-Block Climax (the 5 proofs)

> Do a **§5 RESET** immediately before this act so the attacker starts unblocked.
> Have these panes ready: **Attacker terminal**, **Shuffle browser**, **Portal terminal** (`ssh -t aerosec@10.10.20.100`), **TheHive browser**.

**Scene 6a — Fire one SQLi** · *Camera: Attacker terminal.*
```bash
curl -s "http://10.10.20.100/flights/search?origin=TUN'%20OR%201=1--"
```
Narrate the chain while it runs (~20–40 s): *"Wazuh detects → integratord → TheHive alert + Shuffle webhook → AbuseIPDB + Groq LLM triage → decision → block + tag."*

**Scene 6b — Proof (a): the autonomous decision** · *Camera: Shuffle browser.*
- `http://10.10.50.100:3001` → **Workflows → AeroSec-Alert-Triage-v1 → Executions** (or the **Debug** tab) → open the newest run → click the **AbuseIPDB_Lookup** node → expand output JSON.
- **Point the camera at:**
  ```
  "verdict": { "recommendation": "block", "confidence": 0.95+ },
  "decision": { "should_block": true, "reason": "LLM conf 0.9x >= 0.5", "is_lab_attacker": true },
  "action": "BLOCKED on pfSense",
  "active_response": "AR=200",
  "thehive": "updated ~..."
  ```
- *"The LLM assessed a confirmed SQLi and returned BLOCK at 0.95 confidence. The lab-attacker carve-out bypassed the safety rail, and the pipeline enforced."*

**Scene 6c — Proof (b)+(c): real enforcement on the portal** · *Camera: Portal terminal.*
```bash
sudo grep 10.10.10.100 /var/ossec/logs/active-responses.log | grep '"command":"add"' | tail -1
sudo iptables -L INPUT -n | grep 10.10.10.100
```
**Expected:** a fresh `"command":"add"` for `10.10.10.100`, and `DROP all -- 10.10.10.100`. *"Wazuh active-response dropped the attacker in iptables, right where the traffic actually arrives."*

**Scene 6d — Proof (d): the attacker is cut off** · *Camera: Attacker terminal.*
```bash
curl --max-time 5 http://10.10.20.100/ ; echo "exit=$?"
```
**Expected:** hangs then `exit=28` (timeout). *"Moments ago this returned 200. The attacker is now blackholed."*

**Scene 6e — Proof (e): case management tag** · *Camera: TheHive browser.*
- Refresh **Alerts** → open the newest SQLi alert → show tag **`SOAR:blocked`** and the description `SOAR: risk=…, conf=0.9x, action=BLOCKED on pfSense, ar=AR=200, reason=LLM conf …`.
- *"The alert is automatically annotated with the response taken — a closed loop from detection to enforcement to case record."*

---

## 5. RECORDING — Act IV: The RFC1918 Safety-Rail Control

*The point: the same attack from a trusted internal IP is analyzed but **never** auto-blocked.*

**Scene 7 — Control test** · *Camera: SOC terminal, then Shuffle + TheHive.*
```bash
# Fire the identical SQLi, but from the SOC itself (10.10.50.100, RFC1918 internal)
curl -s "http://10.10.20.100/flights/search?origin=TUN'%20OR%201=1--"
```
- **Shuffle** (newest execution output):
  ```
  "decision": { "should_block": false, "reason": "RFC1918 safety rail", "is_rfc1918": true },
  "action": "not blocked",
  "active_response": "skipped"
  ```
- **Prove it was never blocked** · *Camera: SOC terminal.*
  ```bash
  curl -s -o /dev/null -w "SOC -> portal still = HTTP %{http_code}\n" --max-time 5 http://10.10.20.100/   # EXPECT 200
  ```
- **TheHive:** newest alert tagged **`SOAR:monitored`** (not blocked).
- *"Identical attack, trusted source — the RFC1918 safety rail holds, the SOC keeps its access, and the alert is tagged for monitoring instead of enforcement. The automation is aggressive against threats and safe for the enterprise."*

**Closing line:** *"Detection, enrichment, LLM triage, enforcement, and case management — fully autonomous, with a safety rail. That's AeroSec."*

---

## 6. RESET BETWEEN TAKES

Run on the **SOC** (clears both the pfSense alias and the portal block, restores the attacker to 200):

```bash
# 1. Clear pfSense SOAR_blocked_ips alias
curl -s -u admin:pfsense -X PATCH http://10.10.0.10/api/v2/firewall/alias \
  -H "Content-Type: application/json" -d '{"id":0,"address":[],"detail":[]}' >/dev/null
curl -s -u admin:pfsense -X POST http://10.10.0.10/api/v2/firewall/apply \
  -H "Content-Type: application/json" -d '{"async":false}' >/dev/null

# 2. Remove the firewall-drop DROP(s) on the portal — SURGICAL delete, never a flush
ssh -t aerosec@10.10.20.100 \
 'for ip in 10.10.10.100 10.10.50.100; do while sudo iptables -C INPUT -s $ip -j DROP 2>/dev/null; do sudo iptables -D INPUT -s $ip -j DROP; done; done; echo CLEAN'

# 3. Confirm clean baseline
ssh kali-attacker@10.10.10.100 'curl -s -o /dev/null -w "attacker->portal = %{http_code}\n" --max-time 5 http://10.10.20.100/'   # EXPECT 200
```
> ⛔ **NEVER run `sudo iptables -F INPUT` on the portal.** It wipes the portal's legitimate ACCEPT rules; with the default INPUT policy = DROP the whole host goes dark (and it severs Wazuh agent 002 ↔ manager, because the manager is `10.10.50.100`). Always delete the specific DROP rules as above. If it ever does happen: on the portal console run `sudo iptables -P INPUT ACCEPT`.

---

## 7. IF IT BREAKS ON CAMERA — one-line fixes

| Symptom | One-line fix |
|---|---|
| Webhook POST returns no `execution_id` (just 200) | Workflow not Started → Shuffle UI → open workflow → **Start** toggle (top bar + Webhook node). |
| Shuffle output shows `"summary":"LLM failed"` / `confidence 0.0` | Worker DNS stale or `max_tokens` too low → `sudo docker service update --dns-add 8.8.8.8 --dns-add 1.1.1.1 shuffle-tools_1-2-0` and confirm the Groq node has `max_tokens:1024`. |
| No `OK`/`SHUFFLE-OK` in `integrations.log`; integratord not running | `<integration>` block wiped on restart → re-inject (§8) + `wazuh-control restart`. |
| Wazuh manager won't start — port 1514 "already allocated" | `sudo docker stop tenzir-node` then `docker compose up -d`. |
| `active_response` shows `AR FAILED … agent is not active` | Agent 002 down → check it's `active` (§1 step 3); after any manager restart wait ~60 s for it to reconnect. |
| Attack fires but nothing blocks | Check: agent 002 active, Groq reachable (`curl https://api.groq.com`), pfSense up (`curl -u admin:pfsense http://10.10.0.10/api/v2/system/version`). |
| TheHive alert not tagged | TheHive must be up before firing (`custom-w2thive.py` does `sys.exit(1)` if its POST fails) — `curl http://10.10.50.100:9000/api/status`. |
| Outbound/API calls time out (HTTP 000) | DNS → `printf 'nameserver 8.8.8.8\nnameserver 1.1.1.1\n' | sudo tee /etc/resolv.conf`. |
| **Portal unreachable from every zone after a reset** | You probably ran `iptables -F` → on portal console: `sudo iptables -P INPUT ACCEPT`. |
| Control test (SOC) got blocked anyway | The `<active-response>` block must be **level 16** (not 10); re-check §8, restart manager, wait for agent 002. |

---

## 8. Re-inject the Wazuh blocks (they wipe on container restart)

```bash
MX=single-node-wazuh.manager-1
# <integration> (level 10) + <active-response> firewall-drop (level 16 = SOAR sole enforcer)
sudo docker exec -i $MX python3 <<'PYEOF'
p='/var/ossec/etc/ossec.conf'; c=open(p).read()
integ='''  <integration>
    <name>custom-w2thive.py</name>
    <hook_url>http://10.10.50.100:9000</hook_url>
    <api_key><THEHIVE_API_KEY></api_key>
    <level>10</level>
    <alert_format>json</alert_format>
  </integration>
'''
ar='''  <active-response>
    <disabled>no</disabled>
    <command>firewall-drop</command>
    <location>local</location>
    <level>16</level>
    <timeout>3600</timeout>
  </active-response>
'''
if 'custom-w2thive' not in c: c=c.replace('</ossec_config>',integ+'</ossec_config>',1)
if '<command>firewall-drop</command>' not in c: c=c.replace('</ossec_config>',ar+'</ossec_config>',1)
open(p,'w').write(c); print('blocks ensured')
PYEOF
sudo docker exec $MX /var/ossec/bin/wazuh-control restart
sleep 15 && sudo docker exec $MX /var/ossec/bin/wazuh-control status | grep integratord   # EXPECT running
# then wait ~60s and confirm agent 002 is active again before firing
```

> **Level choice:** `<active-response>` at **level 16** means `firewall-drop` never auto-fires on rule matches (max lab rule level is 14), so the **SOAR pipeline's Wazuh-API call is the only thing that blocks** — which is exactly what lets the RFC1918 safety rail protect internal IPs. If you ever set it back to 10, every level-≥10 alert auto-blocks its srcip (including the SOC) and the control test fails.

---
*Generated 2026-11-09 after a full end-to-end verification run. All five auto-block proofs and the RFC1918 control were confirmed live before this script was written.*
