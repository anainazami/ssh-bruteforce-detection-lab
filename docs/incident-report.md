\# Incident Report: SSH Brute-Force Attack Detection



\## Incident Summary



| Field                  | Value                         |

| ---------------------- | ----------------------------- |

| Incident ID            | IR-SSH-001                    |

| Incident Type          | SSH Brute Force Attack        |

| Severity               | Critical                      |

| Status                 | Resolved                      |

| MITRE ATT\&CK Technique | T1110 - Brute Force           |

| MITRE Sub-Technique    | T1110.001 - Password Guessing |

| Detection Source       | Splunk Enterprise             |

| Analyst                | Anain Azmi                    |

| Date                   | Lab Simulation                |



\---



\## Executive Summary



A brute-force attack was simulated against an Ubuntu Server SSH service using Hydra from a Kali Linux attacker machine. The attack generated multiple failed authentication attempts followed by successful logins, indicating credential compromise.



Splunk successfully detected the activity using custom SPL detection rules and generated a critical alert when a successful login occurred after multiple failed authentication attempts from the same source IP.



\---



\## Environment Details



\### Attacker System



\* Host: Kali Linux

\* IP Address: 192.168.56.101

\* Tool Used: Hydra



\### Victim System



\* Host: Ubuntu Server 24.04

\* IP Address: 192.168.56.102

\* Service Targeted: SSH (Port 22)



\### Monitoring System



\* Splunk Enterprise 10.4

\* Windows Host



\---



\## Attack Description



The attacker executed a password-guessing attack using Hydra against the SSH service running on the Ubuntu server.



\### Attack Command



```bash id="0qlu4g"

hydra -l testuser -P /tmp/passwords.txt ssh://192.168.56.102 -t 4 -V

```



The attack generated multiple authentication failures while attempting credentials from a password list. Eventually, valid credentials were discovered, resulting in successful SSH authentication.



\---



\## Timeline of Events



| Time | Event                                         |

| ---- | --------------------------------------------- |

| T0   | Hydra attack initiated                        |

| T1   | Multiple SSH authentication failures observed |

| T2   | Failed login threshold exceeded               |

| T3   | Successful SSH authentication detected        |

| T4   | Splunk correlation rule triggered             |

| T5   | Critical alert generated                      |

| T6   | Incident investigated and documented          |



\---



\## Indicators of Compromise (IOCs)



| IOC Type       | Value          |

| -------------- | -------------- |

| Source IP      | 192.168.56.101 |

| Destination IP | 192.168.56.102 |

| Service        | SSH            |

| Attack Tool    | Hydra          |

| Technique      | Brute Force    |

| MITRE ID       | T1110          |



\---



\## Evidence Collected



\### Authentication Failures



Observed repeated SSH authentication failures originating from the attacker IP address.



Example Log:



```text id="rx1b55"

Failed password for testuser from 192.168.56.101

```



\### Successful Authentication



Successful login occurred after multiple failed attempts.



Example Log:



```text id="sjkpyw"

Accepted password for testuser from 192.168.56.101

```



\### Detection Alert



Splunk correlation search identified:



\* More than 5 failed login attempts

\* Successful login from the same source IP

\* High-confidence brute-force compromise



Alert Generated:



```text id="9ejt2k"

CRITICAL - Brute Force Succeeded

```



\---



\## Detection Logic



\### Detection Rule



```spl id="3fwl0j"

index=main sourcetype=linux\_secure ("Failed password" OR "Accepted password")

| rex field=\_raw "(?<status>Failed|Accepted) password for (?<user>\\S+) from (?<src\_ip>\\S+)"

| stats count(eval(status="Failed")) as failures,

&#x20;       count(eval(status="Accepted")) as successes

&#x20;       by src\_ip,user

| where failures > 5 AND successes > 0

```



\### Detection Outcome



| Metric              | Value    |

| ------------------- | -------- |

| Failed Attempts     | 21       |

| Successful Logins   | 3        |

| Detection Triggered | Yes      |

| Alert Generated     | Yes      |

| Severity            | Critical |



\---



\## Root Cause Analysis



The attack was successful because valid user credentials existed within the password list used by Hydra. Repeated authentication attempts allowed the attacker to discover correct credentials and gain access to the SSH service.



Contributing factors:



\* Password-based authentication enabled

\* Weak or guessable credentials

\* No account lockout mechanism configured

\* No rate limiting on authentication attempts



\---



\## Impact Assessment



\### Confidentiality



Potential exposure of sensitive information stored on the compromised system.



\### Integrity



Attacker could modify files, configurations, or user accounts after obtaining access.



\### Availability



Attack activity could lead to service degradation if performed at larger scale.



\### Overall Risk



\*\*Critical\*\*



Successful authentication after repeated failed attempts indicates account compromise.



\---



\## Containment and Mitigation



\### Immediate Actions



\* Block attacker IP address

\* Terminate active malicious sessions

\* Reset compromised credentials

\* Review authentication logs



\### Long-Term Recommendations



\* Implement SSH key-based authentication

\* Disable password authentication where possible

\* Enforce strong password policies

\* Configure account lockout controls

\* Enable Multi-Factor Authentication (MFA)

\* Deploy Fail2Ban or similar protection

\* Continuously monitor SSH authentication events



\---



\## Lessons Learned



\* Brute-force attacks generate identifiable authentication patterns.

\* Correlating failed and successful logins significantly improves detection accuracy.

\* Threshold tuning is essential to reduce false positives.

\* MITRE ATT\&CK mapping provides valuable attack context.

\* Splunk can effectively detect credential-access techniques through log correlation.



\---



\## Conclusion



The SSH brute-force attack simulation successfully demonstrated the complete attack lifecycle from credential guessing to account compromise. Custom Splunk detection rules identified the malicious activity, generated a critical alert, and provided visibility through a SOC dashboard.



The exercise validated the effectiveness of threshold-based detections and correlation searches for identifying SSH brute-force attacks aligned with MITRE ATT\&CK T1110/T1110.001.



