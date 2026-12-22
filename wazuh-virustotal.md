# Linking Wazuh to VirusTotal

Wazuh's built-in VirusTotal integration checks file hashes from File Integrity Monitoring (FIM) events against the VirusTotal API and raises an alert on a detection.

##Get a VirusTotal API key

Sign up at virustotal and copy your API key from your profile. The free tier allows 4 requests/minute and 500/day

## Enable File Integrity Monitoring (FIM)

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

## Add the VirusTotal integration block on the manager

Edit `/var/ossec/etc/ossec.conf` on the Wazuh manager :

```xml
<ossec_config>
  <integration>
    <name>virustotal</name>
    <api_key>YOUR_VIRUSTOTAL_API_KEY</api_key>
    <group>syscheck</group>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

Optional:
- `<rule_id>554,550,553</rule_id>` restrict to specific FIM rule IDs instead of the whole `syscheck` group.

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
