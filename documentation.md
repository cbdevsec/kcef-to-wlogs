## Documentation du projet:
# Centralisation des événements de sécurité du système informatique

## Etapes de réalisation:
- Décision de port utiliser avec syslog: 514/tcp
- Port utilisée avec les syslog de fortinet firewall
```xml
<logall>yes</logall>
```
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
#### Used regular expressions:
```xml
 \bX="([^"]*)"
```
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
- Test avec une ligne de log avec 
```bash
/var/ossec/bin/wazuh-logtest
```
- Output: 
- Lab:
```md
**Phase 1: Completed pre-decoding.
       full event: '00000dd [event@23668 et="000000dd" tdn=
"Behavior Detection" etdn="Task started" hdn="****" hi
p="X.X.X.X" gn="****" kscf
qdn="****"] Event type: Task started\r\nName: ****.exe\
r\nApplication path: C:\Program Files (×86) \Kaspersky Lab\K
ES.14.1.0 \r\nUser: **** NT\****\r\nCompo
nent: Behavior Detection\r\nResult description: Task started
\r\nobject type: Subsystem\r\nobj ect name: Behavior Detecti
on input. type: log @timestamp: Nov 30, 2026 @ 08:54:27.531
location: X.X.X.X id: ****.****'

**Phase 2: Completed decoding.
       name: 'ksc'
       ksc.app_name: '****.exe'
       ksc.app_path: 'C:\Program Files (×86) \Kaspersky Lab
\KES.14.1.0 '
       ksc.component: 'Behavior Detection'
       ksc.event_name: 'Task started'
       ksc.event_type: 'Behavior Detection'
       ksc.event_type_id: '000000dd'
       ksc.group: '****'
       ksc.host_ip: 'X.X.X.X'
       ksc.host_name: '****'
       ksc.message: 'Event type: Task started\r\nName: ****.
exe\r\nApplication path: C:\Program Files (×86) \Kaspersky L
ab\KES.14.1.0 \r\nUser: **** NT\Système (Initiator)\r\nC
omponent: Behavior Detection\r\nResult description: Task sta
rted\r\nobject type: Subsystem\r\nobj ect name: Behavior Det
ection input. type: log @timestamp: Nov 30, 2026 @ 08:54:27.
531 location: X.X.X.X id: ****.****'
       ksc.server_name: '****'
       ksc.user: '**** NT\****'
```


Entreprise:
```md
       full event: '00000dd [event@23668 et="000000dd" tdn=
"Behavior Detection" etdn="Task started" hdn="****" hi
p="X.X.X.X" gn="****" kscf
qdn="****"] Event type: Task started\r\nName: ****.exe\
r\nApplication path: C:\Program Files (×86) \Kaspersky Lab\K
ES.14.1.0 \r\nUser: **** NT\****\r\nCompo
nent: Behavior Detection\r\nResult description: Task started
\r\nobject type: Subsystem\r\nobj ect name: Behavior Detecti
on input. type: log @timestamp: Nov 30, 2026 @ 08:54:27.531
location: X.X.X.X id: ****.****'

**Phase 1: Completed pre-decoding.
       full event: ':1 2026-11-30T07:52:25.000Z ****.
****.1ocal KES|11.0.0.0-8'

**Phase 2: Completed decoding.
       No decoder matched.
```
