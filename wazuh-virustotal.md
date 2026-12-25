# Linking Wazuh to VirusTotal

## Get a VirusTotal API key
Sign up at virustotal and copy your API key from your profile. The free tier allows 4 requests/minute and 500/day

## secure the api key:
create `/var/ossec/etc/vt_key` and put the key inside:
```bash
sudo install -o root -g wazuh -m 640 /dev/null /var/ossec/etc/vt_key #so only root and wazuh group can use it
sudoedit /var/ossec/etc/vt_key
#paste key here so it doesnt stay in shell history
```

## Enable File Integrity Monitoring (FIM)
Wazuh's built-in VirusTotal integration checks file hashes from File Integrity Monitoring (FIM) events against the VirusTotal API and raises an alert on a detection.
The VirusTotal integration only fires on files FIM is already watching, so this must be configured first. On each monitored agent (or in a shared agent group), edit `/var/ossec/etc/ossec.conf` (agent) or the group config (manager, `/var/ossec/etc/shared/<group>/agent.conf`):
```xml
<ossec_config>
  <syscheck>
    <disabled>no</disabled>
    <directories realtime="yes" report_changes="yes">/bin,/sbin,/usr/bin,/usr/sbin</directories>
    <directories realtime="yes" report_changes="yes">C:\Windows\System32</directories>
  </syscheck>
</ossec_config>
```

### wrapper to use secure key in fim integration:
add in `/var/ossec/integrations/custom-virustotal-fim`
```python
#!/var/ossec/framework/python/bin/python3
import runpy, sys

with open("/var/ossec/etc/vt_api_key") as f:
    sys.argv[2] = f.read().strip()

runpy.run_path("/var/ossec/integrations/virustotal.py", run_name="__main__")
```
```bash
sudo chown root:wazuh /var/ossec/integrations/custom-virustotal-fim
sudo chmod 750 /var/ossec/integrations/custom-virustotal-fim
```

## Add the VirusTotal integration block on the manager
Edit `/var/ossec/etc/ossec.conf` on the Wazuh manager :
```xml
<ossec_config>
  <integration>
    <name>custom-virustotal-fim</name>
    <group>syscheck</group>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```
Optional:
- `<rule_id>554,550,553</rule_id>` restrict to specific FIM rule IDs instead of the whole `syscheck` group.

## for ksc decoded log's hashes:
add `vt_kas_int` to `/var/ossec/integrations/`
```python
#!/var/ossec/framework/python/bin/python3
import json, re, sys
from socket import socket, AF_UNIX, SOCK_DGRAM
from urllib.request import Request, urlopen
from urllib.error import HTTPError

HASH_FIELD = "ksc.object_SHA256"  
QUEUE = "/var/ossec/queue/sockets/queue"

with open(sys.argv[1]) as f:
    alert = json.load(f)
with open("/var/ossec/etc/vt_api_key") as f:
    api_key = f.read().strip()

value = str(alert.get("data", {}).get(HASH_FIELD, "")).strip().lower()
if not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", value):
    sys.exit(0)

result = {"hash": value, "source_alert_id": alert.get("id"),
          "source_rule_id": alert["rule"]["id"]}
try:
    req = Request(f"https://www.virustotal.com/api/v3/files/{value}",
                  headers={"x-apikey": api_key})
    with urlopen(req, timeout=10) as r:
        attr = json.load(r)["data"]["attributes"]
    stats = attr["last_analysis_stats"]
    result.update(status="found", malicious=stats["malicious"],
                  suspicious=stats["suspicious"])
except HTTPError as e:
    result.update(status="not_found" if e.code == 404 else f"error_{e.code}")
except Exception as e:
    result.update(status="error", detail=str(e))

agent = alert.get("agent", {})
location = "vt-kaspersky"
if agent.get("id", "000") != "000":
    location = f"[{agent['id']}] ({agent['name']}) {agent.get('ip', 'any')}->vt-kaspersky"

msg = json.dumps({"integration": "vt-kaspersky", "vt": result})
with socket(AF_UNIX, SOCK_DGRAM) as s:
    s.connect(QUEUE)
    s.send(f"1:{location}:{msg}".encode())
```
```bash
sudo chown root:wazuh /var/ossec/integrations/custom-vt-kaspersky
sudo chmod 750 /var/ossec/integrations/custom-vt-kaspersky
```

## in `/var/ossec/etc/ossec.conf` add the custom integration (after adding vt_kas_int to `/var/ossec/integrations/`
```xml
<integration>
  <name>custom-vt-kaspersky</name>
  <rule_id>KASPERSKY_RULE_IDS</rule_id> <!-- comma-separated -->
  <alert_format>json</alert_format>
</integration>
```

### rules for results:
in `/var/ossec/etc/rules` for custom rules
```xml
<group name="virustotal,kaspersky,">
  <rule id=" " level="3">
    <decoded_as>json</decoded_as>
    <field name="integration">^vt-kaspersky$</field>
    <description>VirusTotal lookup: $(vt.status) for $(vt.hash)</description>
  </rule>

  <rule id=" " level="12">
    <if_sid>ID OF PREVIOUS RULE</if_sid>
    <field name="vt.malicious">^[1-9]</field>
    <description>VirusTotal: $(vt.malicious) engines flag $(vt.hash)</description>
  </rule>
</group>
```

## Restart the manager
```bash
sudo systemctl restart wazuh-manager
```
## Verify it's running
```bash
tail -f /var/ossec/logs/integrations.log
```
Trigger a test: modify or create a file inside a monitored directory. check `/var/ossec/logs/ossec.log` for integration errors.

## What the resulting alert looks like
```json
{
  "virustotal": {
    "found": "1",
    "malicious": "1",
    "positives": "45",
    "total": "70",
    "permalink": "https://www.virustotal.com/..."
  }
}
```
