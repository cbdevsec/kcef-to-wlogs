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
- verify last step:
```bash
curl -k -u admin:password -X PUT "https://wazuhip:indexerport/_snapshot/my_backup/_verify"
```
- create snapshot:
```bash
curl -k -u admin:password -X PUT "https://wazuhip:indexerport/_snapshot/my_backup/snapshot_1?wait_for_completion=true"
```
- list and check snapshots:
```bash
curl -k -u admin:password "https://wazuhip:indexerport/_snapshot/my_backup/_all?pretty"
curl -k -u admin:password -X PUT "https://wazuhip:indexerport/_snapshot/my_backup/snapshot_1/_status?pretty"
```
### Dashboard backup:
```bash
cp -a /etc/wazuh-dashboard /backup/wazuh-$(date +%F)/wazuh-dashboard #dashboard files
cp -a /usr/share/wazuh-dashboard/data/wazuh/config /backup/wazuh-$(date +%F)/wazuh-dashboard-conf #dashboard conf files
```

## Upgrading the server:
- add or update the wazuh repo:
```bash
curl -s https://package.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring: /usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg 
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | tee /etc/apt/sources.list.d/wazuh.list
apt-get update #if previously help packages unhold them first using apt-mark unhold
```
### upgrading indexer: (node by node if in cluster)
- disable shard allocation: (to stop balancing when a node is down)
```bash
curl -k -u admin:password -X PUT "https://indexerip:port/_cluster/settings" -H 'Content-Type: application/json' -d '{"persistent":{"cluster.routing.allocation.enable":"primaries"}}' #set to null to re-enable
```
- flush:
```bash
curl -k -u admin:password -X POST "https://inxederip:port/_flush"
```

- stop services that depend on indexer then indexer itself
```bash
systemctl stop filebeat
systemctl stop wazuh-dashboard
systemctl stop wazuh-indexer
```

- upgrade:
```bash
apt-get install wazuh-indexer
```
- start & enable:
```bash
systemctl daemon-reload && systemctl enable --now wazuh-indexer
```

- re-enable shard allocation:
```bash
curl -k -u admin:password -X PUT "https://indexerip:port/_cluster/settings" -H 'Content-Type: application/json' -d '{"persistent":{"cluster.routing.allocation.enable":null}}'
```

### upgrading wazuh manager:
- stop filebeat service:
```bash
systemctl stop filebeat
```

- upgrade manager:
```bash
apt-get install wazuh-manager
```

#### update filebeat:
- Download the Wazuh Filebeat module
```bash
curl -s https://packages.wazuh.com/4.x/filebeat/wazuh-filebeat-0.4.tar.gz | tar -xvz -C /usr/share/filebeat/module
```
The 0.4 in the filename is the module's own version, not the Wazuh version.

- Download the alerts template <VERSION> is the wazuh version you are updating to.
```bash
curl -so /etc/filebeat/wazuh-template.json https://raw.githubusercontent.com/wazuh/wazuh/v<VERSION>/extensions/elasticsearch/7.x/wazuh-template.json
chmod go+r /etc/filebeat/wazuh-template.json
```

- Restart Filebeat and load the template and pipelines
```bash
systemctl daemon-reload
systemctl enable filebeat
systemctl start filebeat
```

- Then upload the new template and pipelines:
```bash
filebeat setup --pipelines
filebeat setup --index-management -E output.logstash.enabled=false
```

- Verify
```bash
filebeat test config
filebeat test output
```

- start services:

