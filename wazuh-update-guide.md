# Wazuh Update: A guide

## Upgrade oeder:
- Indexer
- Manager + filebeat
- Dashboard
- Agents

Jumping across major versions needs MIGRATION not just a package update.

## checklist:
- note current ver:
```bash
/var/ossec/bin/wazuh-control info
dpkg -l | grep wazuh
dpkg -l | grep filebeat
```
- confirm health:
```bash
systemctl status wazuh-manager
systemctl status wazuh-dashboard
systemctl status wazuh-indexer
curl -k -u admin:password https://managerip:port/_cluster/health?pretty #green on clusters / yellow on single node = healthy
```
- check free disk space
- check compatibility of custom integrations

## Performing Backup (most important step sinn cooked)
### manager backup:
```bash
mkdir -p /backup/wazuh-$(date +%F)
cp -a /var/ossec/etc /backup/wazuh-$(date +%F)/ossec-etc #has ossec.conf and custom integrations
cp -a /var/ossec/ruleset/rules /backup/wazuh-$(date +%F)/ruleset/rules #has ksc decoder rules
cp -a /var/ossec/ruleset/decoders /backup/wazuh-$(date +%F)/ruleset/decoders #has ksc decoder (i think)
cp -a /var/ossec/api/configuration /backup/wazuh-$(date +%F)/api-config #has api config
cp -a /var/ossec/queue/ /backup/wazuh-$(date +%F)/queue #has agent related config
cp -a /etc/filebeat /backup/wazuh-$(date +%F)/filebeat #filebeat duh
```
### Indexer backup: 
```bash
cp -a /etc/wazuh-indexer /backup/wazuh-$(date +%F)/wazuh-indexer #indexer conf files
```
#### Indexer Snapshot:
```bash
mkdir -p /mnt/wazuh-snapshots
chown -R wazuh-indexer:wazuh-indexer /mnt/wazuh-snapshots
```
- add repo path to /etc/wazuh-indexer/opensearch.yml
```yml
path.repo: ["mnt/wazuh-snapshots"]
```
- restart indexer:
```bash
systemctl restart wazuh-indexer
```
- register the repo:
```bash
curl -k -u admin:password -X PUT "https://wazuhip:indexerport/_snapshot/my_backup" \ 
    -H 'Content-Type: application/json' -d '
    {
        "type": "fs",
        "settings": {
            "location": "/mnt/wazuh-snapshots",
            "compress": true
        }
    }'
```
to be continued