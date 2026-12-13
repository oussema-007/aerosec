> **Public copy — secrets redacted.** API keys and lab passwords have been replaced with `<PLACEHOLDERS>`. Vendor defaults (e.g. `kali/kali`, `pfsense`, Wazuh docker defaults) and the deliberately weak portal login `admin/admin123` are kept because they are part of the lab design. Set your own values when rebuilding.

# AeroSec — Session Handoff

**Project:** AeroSec — five-zone airport IT/OT security lab (OACA internship, portfolio-grade)
**Currently on:** Part 13 — End-to-End SOAR Demo
**Handoff date:** 2026-09-27

> **Read this before proposing anything.** Everything under "Already tried / already fixed" was resolved earlier — don't re-suggest those. The one remaining blocker is at the end under "Next step".

---

## 1. Where we are

The full autonomous SOAR pipeline is proven end-to-end **except for the actual traffic block** on the attacker. Chain runs correctly:

```
SQLi from Kali Attacker → Wazuh detection → integratord → custom-w2thive.py
   → Shuffle webhook → AbuseIPDB enrichment → Groq LLM triage (block @ 0.96)
   → pfSense alias populated (10.10.10.100 added to SOAR_blocked_ips)
   → TheHive alert tagged SOAR:blocked
```

But the attacker traffic is **not actually dropped** — verified from Kali Attacker:
`curl "http://10.10.20.100/" → Status: 200`.

---

## 2. The one remaining blocker

**pfSense cannot enforce the block.** The Landside (10.10.10.0/24) → DMZ (10.10.20.0/24) traffic goes through SW1 (L3 switch, Rule 300) and **never traverses pfSense**. The pfSense alias getting populated is symbolic only — no traffic reaches those rules.

This is documented in the master guide (§9.3 area): *"Snort on pfSense only inspects WAN/uplink traffic. Landside→DMZ attacks traverse SW1 directly (Rule 300) and never reach pfSense."*

**Decided approach (do NOT re-debate):** Keep the pfSense alias update as the *central record* + TheHive tag as *case management*, and add **Wazuh active-response (`firewall-drop`) on dmz-portal agent 002** as the actual enforcement layer. iptables on the DMZ portal drops the traffic where it actually arrives.

Rerouting SW1 through pfSense was rejected — would break the lab's segmentation topology.

---

## 3. Already tried / already fixed — DO NOT re-suggest these

| Problem | Root cause | Fix |
|---|---|---|
| Autonomous webhook trigger not firing (Phase 13.0.5) | `<integration>` block missing from `ossec.conf` — wazuh-integratord not even running | Block re-inserted, manager restarted. **Persistence:** bind-mount `./ossec.conf.with-integration:/var/ossec/etc/ossec.conf` added to docker-compose.yml |
| Groq LLM returning HTTP 403 from inside Docker | Cloudflare error 1010 — bot detection blocked Python's default User-Agent | Added `"User-Agent":"curl/8.0"` header to Groq request in Shuffle execute_python node |
| TheHive audit events flooding Shuffle | TheHive sends notification webhooks to the same URL | Branch condition on Extract_srcip drops non-Wazuh payloads; early-exit guard also added in execute_python code |
| pfSense block rule at position 4 (below allow-all LAN rules) | pfSense evaluates top-down | Rule moved to position 2 via pfSense UI (drag). Still doesn't help because of the SW1 issue above |
| NAT/DNS broken | Kali NAT DNS is IPv6-only | `sudo dhcpcd eth1` + delete lab default route + add explicit `10.10.0.0/16` route + force `/etc/resolv.conf` to 8.8.8.8/1.1.1.1 |
| Shuffle OpenSearch crash-looping | RAM pressure with 10+ containers on 8 GB VM | Stopped TheHive stack + wazuh.dashboard during testing; load dropped from 38 to 18 |
| Webhook UUID mismatch, clock skew, NAT connectivity | — | All ruled out during Phase 13.0.5 diagnosis |
| Trigger restart in Shuffle UI | — | Tried repeatedly, no effect. Don't suggest it |

---

## 4. Known gotchas still live

- **CONF_THRESHOLD edit to 0.85 not persisting in Shuffle UI** — decision reason still shows `>= 0.5`. Not blocking (0.96 passes both), but needs a re-investigation later.
- **`<integration>` block wipes on container restart** — bind-mount workaround applied but was NOT yet confirmed working when the session paused (port 1514 was stuck from an old docker-proxy).
- **Wazuh manager image is `4.9.2-part11`**, NOT the `4.9.2-part12` referenced in the guide. Content is current via `wazuh_etc` volume. (Guide §14.11 gotcha #5.)

---

## 5. Environment quick reference

- **Kali SOC:** 10.10.50.100 — 8 GB RAM (currently upped to ~10 GB), 10 containers normally up
- **Kali Attacker:** 10.10.10.100 (Landside)
- **DMZ portal (Flask):** 10.10.20.100 — Wazuh agent 002
- **DC01:** 10.10.40.100 — Wazuh agent 001
- **pfSense:** 10.10.0.10 — REST API v2.4.3 on HTTP port 80, basic auth `admin:pfsense`
- **Wazuh Manager API:** port 55000, creds in docker-compose.yml: `API_USERNAME=wazuh-wui`, `API_PASSWORD=MyS3cr37P450r.*-`
- **Shuffle:** frontend `http://10.10.50.100:3001`, backend `:5001`
- **TheHive:** `http://10.10.50.100:9000` (currently **stopped** for RAM headroom)
- **Cortex:** stopped (analyzer execution has Docker-in-Docker limitation — deferred)

**Shuffle workflow:** `AeroSec-Alert-Triage-v1`
- ID: `aed3abdf-5fea-4e56-bd0e-cfaa84616f46`
- Webhook UUID: `webhook_fcbd3659-0f28-41c6-933e-80db47471b61`

**Attack trigger (from Kali Attacker):**
```bash
curl -s "http://10.10.20.100/flights/search?origin=TUN'%20OR%201=1--"
```
Trips Wazuh rule 100210 (level 12, T1190).

---

## 6. Lab bring-up checklist (run first every session)

```bash
# NAT + DNS
sudo dhcpcd eth1
sudo ip route del default via 10.10.50.1 dev eth0 2>/dev/null
sudo ip route add 10.10.0.0/16 via 10.10.50.1 dev eth0 2>/dev/null
echo -e "nameserver 8.8.8.8\nnameserver 1.1.1.1" | sudo tee /etc/resolv.conf

# Verify state
sudo docker ps --format "table {{.Names}}\t{{.Status}}" | grep -E "shuffle|wazuh"
sudo docker compose -f ~/wazuh-docker/single-node/docker-compose.yml \
  exec -T wazuh.manager grep -c "custom-w2thive" /var/ossec/etc/ossec.conf   # expect 1
sudo docker compose -f ~/wazuh-docker/single-node/docker-compose.yml \
  exec -T wazuh.manager ps aux | grep -v grep | grep integratord             # expect running
curl -s -o /dev/null -w "Groq: %{http_code}\n" https://api.groq.com          # expect 200
```

**If integratord not running or grep returns 0** → the bind-mount isn't holding. Re-inject:
```bash
sudo docker compose -f ~/wazuh-docker/single-node/docker-compose.yml \
  exec -T wazuh.manager python3 -c "
with open('/var/ossec/etc/ossec.conf') as f: c = f.read()
if 'custom-w2thive' not in c:
    with open('/var/ossec/etc/ossec.conf', 'a') as f:
        f.write('''
<ossec_config>
  <integration>
    <name>custom-w2thive.py</name>
    <hook_url>http://10.10.50.100:9000</hook_url>
    <api_key><THEHIVE_API_KEY></api_key>
    <level>10</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
''')
    print('INSERTED')
else: print('ALREADY PRESENT')
"
sudo docker compose -f ~/wazuh-docker/single-node/docker-compose.yml \
  exec -T wazuh.manager /var/ossec/bin/wazuh-control restart
```

**If CPU is pegged:** stop TheHive stack and wazuh.dashboard:
```bash
sudo docker stop thehive thehive-cassandra thehive-elasticsearch thehive-cortex
sudo docker compose -f ~/wazuh-docker/single-node/docker-compose.yml stop wazuh.dashboard
```

---

## 7. Next step — Wazuh active-response wiring (Phase 13.x)

### Phase A — Confirm bind-mount persistence
Last session ended with a port 1514 stuck-proxy conflict during the container recreate. Verify the bind-mount held after the fix (`sudo kill -9 <docker-proxy PIDs>` + `sudo docker compose up -d wazuh.manager`). If the integration block is present after that recreate without re-injection, persistence is solved for good.

### Phase B — Test Wazuh active-response manually (before Shuffle wiring)

1. Get a Wazuh API auth token:
```bash
TOKEN=$(curl -sk -u wazuh-wui:'MyS3cr37P450r.*-' -X POST \
  "https://10.10.50.100:55000/security/user/authenticate?raw=true")
echo "$TOKEN"
```

2. Confirm `firewall-drop` is available on agent 002:
```bash
curl -sk -H "Authorization: Bearer $TOKEN" \
  "https://10.10.50.100:55000/agents/002" | python3 -m json.tool | head -20
```

3. Trigger firewall-drop manually against a test IP (use 9.9.9.9 to avoid locking anything real):
```bash
curl -sk -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -X PUT "https://10.10.50.100:55000/active-response?agents_list=002" \
  -d '{
    "command":"firewall-drop0",
    "arguments":["-"],
    "alert":{"data":{"srcip":"9.9.9.9"}}
  }'
```

4. On the DMZ portal itself, verify iptables now has the DROP rule:
```bash
ssh <dmz-portal user>@10.10.20.100 "sudo iptables -L -n | grep 9.9.9.9"
```

5. If successful, unblock the test IP:
```bash
curl -sk -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -X PUT "https://10.10.50.100:55000/active-response?agents_list=002" \
  -d '{"command":"firewall-drop0","arguments":["delete","-","9.9.9.9"],"alert":{"data":{"srcip":"9.9.9.9"}}}'
```

**Note:** `firewall-drop0` is the standard name — some Wazuh versions use `firewall-drop` (no `0`). If step 3 errors on unknown command, try without the trailing zero.

### Phase C — Wire into Shuffle execute_python node

Add this to the `AbuseIPDB_Lookup` node code, right after the pfSense block section and before the TheHive section:

```python
ar_status = "skipped"
if should_block:
    try:
        # Get API token (cache-worthy but fresh per exec is fine for demo)
        tok = requests.post("https://10.10.50.100:55000/security/user/authenticate?raw=true",
            auth=("wazuh-wui","MyS3cr37P450r.*-"), verify=False, timeout=10).text.strip()
        # Trigger firewall-drop on DMZ portal
        r_ar = requests.put(
            "https://10.10.50.100:55000/active-response?agents_list=002",
            headers={"Authorization":f"Bearer {tok}","Content-Type":"application/json"},
            json={"command":"firewall-drop0","arguments":["-"],
                  "alert":{"data":{"srcip":srcip}}},
            verify=False, timeout=10)
        ar_status = f"AR={r_ar.status_code}"
    except Exception as e:
        ar_status = f"AR FAILED: {e}"
```

Also add `"active_response":ar_status` to the final `print(json.dumps(...))`.

### Phase D — Live-fire full chain

1. Clear pfSense alias
2. Restart TheHive if we want the tagging step to also work (optional for this test)
3. Fire SQLi from Kali Attacker: `curl "http://10.10.20.100/flights/search?origin=TUN'%20OR%201=1--"`
4. Wait 90 seconds
5. Verify all five artifacts:
   - Shuffle Debug: `action=BLOCKED on pfSense`, `active_response=AR=200`
   - pfSense alias: contains `10.10.10.100`
   - DMZ portal iptables: DROP rule for `10.10.10.100`
   - **From Kali Attacker:** `curl --max-time 5 "http://10.10.20.100/"` → **should time out**
   - TheHive alert: `SOAR:blocked` tag (if TheHive running)

---

## 8. After the demo works — remaining Part 13 phases

Per master guide §16.24 evidence checklist:

**Phase 13.2 — 8 evidence screenshots** to `~/evidence/part13/`:
1. Shuffle Debug — execution showing `BLOCKED on pfSense`
2. Shuffle Debug — RFC1918 safety rail (SOC IP test)
3. pfSense alias showing `10.10.10.100` in `SOAR_blocked_ips`
4. TheHive alert with `SOAR:blocked` tag
5. Shuffle Build tab — workflow graph
6. `integrations.log` showing `SHUFFLE-OK: rule=100210 status=200`
7. pfSense Firewall Rules — SOAR block rule at top of LAN
8. Attacker curl timing out post-block

**Phase 13.3 — Brute-force scenario:** trigger rule 100230 (level 10), expect LLM verdict `monitor` at lower confidence → `SOAR:monitored` tag, no block. Proves the confidence threshold path.

**Phase 13.4 — A4/A5 backlog retirement:**
- A4: authenticated webshell upload with captured session cookie (`~/evidence/part10/attack/creds/cookies.txt`) → rule 100220 (level 14, T1505.003) + FIM forensics
- A5: RCE handling decision fork
- Build unified SOC-analyst narrative timeline (Parts 10+12+13 interleaved)

---

## 9. Working style expectation (for the next Claude)

- Full phased plan first, get approval, then step-by-step with verification gates
- Format: Why/Purpose → Commands → Verification checklist → Failure modes
- **Cross-check the master guide (`AeroSec-Complete-Project-Guide.md`) AND this handoff before proposing any diagnostic step**
- If something is in section 3 above, don't re-suggest it — explain why the new idea is different first
- Don't create/update output files on each debug attempt — only update the deliverable once the issue is actually confirmed solved

---

**Master guide file:** `AeroSec-Complete-Project-Guide.md` — attach to the new session too.
