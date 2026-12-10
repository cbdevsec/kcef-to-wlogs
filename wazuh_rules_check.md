# Wazuh rules check

## Verification des rules id:
### list all used rule ids:
```bash
grep -rhoP '<rule id="\K[0-9]+' /var/ossec/ruleset/rules/ /var/ossec/etc/rules/ | sort -n | uniq
```
### check one specifiic rule id:
```bash
grep -rhoP '<rule id="\K[0-9]+' /var/ossec/etc/rules/ | sort -n | tail -1
```
### liste des rules id dans ksc_rules.xml:
```bash
100500 level 3 #all ksc logs pour pouvoir les voir dans wazuh_alerts*
100501 level 3 #evenements de test de connection entre ksc et wazuh
100502 level 12 #detection de malware ou Threat
100503 level 8 #failure detection protection change ou expiration
100504 level 5 #update upgrade et patch
100505 level 4 #login logout
100506 level 6 #policy ou config
100507 level 7 #scan et quarantine
```