## Documentation du projet:
# Centralisation des événements de sécurité du système informatique

## Etapes de réalisation:
    - Décision de port utiliser avec syslog: 514/tcp
    - Port utilisée avec les syslog de fortinet firewall
    - <logall>yes</logall>
    - IP, port et protocol dans KSC settings: 
    - Export to siem > IP, Port, Syslog, TCP
    - Configuration des listes des événements à exporter (Device controls)
    - Verification de flux de donees de ksc vers wazuh (wazuh-archive*)
    - Exportation d’un échantillon pour construire le décodeur
    - Construction du décodeur
    - Integration dans wazuh
    - Verification des resultats

## Construction du décodeur:
### Header fields: 
    - et = event type id
    - tdn = event type
    - etdn = event name
    - hdn = host
    - hip = host ip
    - gn = group name
    - kscfqdn = ksc server name    
#### Used regular expressions: \bX="([^"]*)"
(X is the respective header field)
### Message fields: 
    - Name= app name
    - Application Path= app_path
    - User= user
    - Component= component
#### Used regular expressions:
    - App_name: 
    ```xml
    (?:\s|\\n)Name\s*:\s*(.*?)(?=\\r\\n|$)
    ``` 
   - App_path: 
    ```xml
    (?:\s|\\n)Application\s+path\s*:\s*(.*?)(?=\\r\\n|$)
    ```
    - User: 
    ```xml
    (?:\s|\\n)User\s*:\s*(.*?)(?=\\r\\n|$)
    ```
    - Component: 
    ```xml
    (?:\s|\\n)Component\s*:\s*(.*?)(?=\\r\\n|$)
    ```
### The rest of the message is written inside ksc.message as a field.
#### Used regular expression: 
    ```xml
    \]\s(.+)$
    ```
## Intégration du décodeur dans wazuh:
```bash
mv ksc_decoder.xml  /var/ossec/etc/decoders/decoder.xml
systemctl restart wazuh-manager.service 
```
Test avec une ligne de log avec 
```bash
/var/ossec/bin/wazuh-logtest
```
Output: 
Lab:
```md
**Phase 1: Completed pre-decoding.
       full event: '00000dd [event@23668 et="000000dd" tdn=
"Behavior Detection" etdn="Task started" hdn="HQ-DBD-L09" hi
p="10.10.20.169" gn="Direction Business Déve loppement" kscf
qdn="hq-inf-app"] Event type: Task started\r\nName: avp.exe\
r\nApplication path: C:\Program Files (×86) \Kaspersky Lab\K
ES.14.1.0 \r\nUser: AUTORITE NT\Système (Initiator)\r\nCompo
nent: Behavior Detection\r\nResult description: Task started
\r\nobject type: Subsystem\r\nobj ect name: Behavior Detecti
on input. type: log @timestamp: Nov 30, 2026 @ 08:54:27.531
location: 10.10.50.243 id: 1796025267.1424428256'

**Phase 2: Completed decoding.
       name: 'ksc'
       ksc.app_name: 'avp.exe'
       ksc.app_path: 'C:\Program Files (×86) \Kaspersky Lab
\KES.14.1.0 '
       ksc.component: 'Behavior Detection'
       ksc.event_name: 'Task started'
       ksc.event_type: 'Behavior Detection'
       ksc.event_type_id: '000000dd'
       ksc.group: 'Direction Business Déve loppement'
       ksc.host_ip: '10.10.20.169'
       ksc.host_name: 'HQ-DBD-L09'
       ksc.message: 'Event type: Task started\r\nName: avp.
exe\r\nApplication path: C:\Program Files (×86) \Kaspersky L
ab\KES.14.1.0 \r\nUser: AUTORITE NT\Système (Initiator)\r\nC
omponent: Behavior Detection\r\nResult description: Task sta
rted\r\nobject type: Subsystem\r\nobj ect name: Behavior Det
ection input. type: log @timestamp: Nov 30, 2026 @ 08:54:27.
531 location: 10.10.50.243 id: 1796025267.1424428256'
       ksc.server_name: 'hq-inf-app'
       ksc.user: 'AUTORITE NT\Système (Initiator)'
```


Entreprise:
```md
:1 2026-11-30T07:52:25.000Z hq-dbd-109.tta.1ocal KES|11.0.0.
0-8
00000dd [event@23668 et="000000dd" tdn="Behavior Detection"
etdn="Task started" hdn="HQ-DBD-L09" hip="10.10.20.169" gn="
Direction Business Déve loppement" kscfqdn="hq-inf-app"] Eve
nt type: Task started\r\nName: avp.exe\r\nApplication path:
C:\Program Files (×86) \Kaspersky Lab\KES.14.1.0 \r\nUser: A
UTORITE NT\Système (Initiator)\r\nComponent: Behavior Detect
ion\r\nResult description: Task started\r\nobject type: Subs
ystem\r\nobj ect name: Behavior Detection input. type: log @
timestamp: Nov 30, 2026 @ 08:54:27.531 location: 10.10.50.24
3 id: 1796025267.1424428256
**Phase 1: Completed pre-decoding.
       full event: ':1 2026-11-30T07:52:25.000Z hq-dbd-109.
tta.1ocal KES|11.0.0.0-8'

**Phase 2: Completed decoding.
       No decoder matched.
```
