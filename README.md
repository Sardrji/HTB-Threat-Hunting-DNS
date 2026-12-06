# HTB-Threat-Hunting-DNS
# Threat Hunt Report: Virut DGA & Log4Shell (`CVE-2021-44228`) C2 Infrastructure Correlation

**Platform:** Hack The Box (HTB) Academy — *Threat Hunting with DNS* (Hard)  
**Target Environment:** `ACADEMY-LTSDFND-THRTHNTG` (`10.129.239.96`)  
**Telemetry Sources:** Suricata IDS Alerts, DNS Query/Response Logs, Perimeter Firewall Logs  
**MITRE ATT&CK Mapping:** `T1568.002` (Domain Generation Algorithms), `T1071.001` (Application Layer Protocol: Web Protocols), `T1190` (Exploit Public-Facing Application)

---

## 1. Executive Summary
During a proactive threat hunt focused on anomalous DNS behavior, an IDS alert indicated potential Domain Generation Algorithm (DGA) activity associated with the **Virut** malware family. By pivoting across DNS resolution records, perimeter firewall logs, and correlated IDS telemetry, I identified an active command-and-control (C2) channel to external infrastructure (`113.88.23.11`) over HTTPS (`TCP/443`). Further cross-referencing of the C2 IP address revealed a secondary intrusion vector: an outbound **Apache Log4j Remote Code Execution (`CVE-2021-44228`)** exploitation attempt originating from a separate internal host (`10.200.200.10`), indicating multi-host exposure to the same malicious infrastructure.

---

## 2. Investigation Methodology & Attack Chain Reconstruction

### Phase 1: DNS-Based DGA Detection
* **Hypothesis:** Malware utilizing DGA generates high volumes of pseudo-random domain queries that frequently fail to resolve (`NXDOMAIN`), which can be surfaced via DNS and IDS telemetry.
* **Telemetry Pivoting:** Queried IDS alert signatures (`data.alert.signature`) related to DNS anomalies.
* **Findings:**
  * **Triggered Signature:** `ETPRO TROJAN Possible Virut DGA NXDOMAIN Responses (com)`
  * **Compromised Internal Source IP:** `172.16.11.11`
  * **Queried Malicious Domain:** `nptnsx.com`
* **Analysis:** Internal host `172.16.11.11` exhibited DGA-like DNS resolution behavior consistent with Virut malware attempting to locate an active C2 domain.
* **Proof of Work:**  
  ![Virut DGA IDS Alert]([./images/01-virut-dga-ids-alert.png](https://lh3.googleusercontent.com/gg/AJWXcNchjVg2kFRPI_H240crskFOwLBp9tRwdymYAKGjOm9UVRIydE8WMSO4V9wnSgrEKiH4oSfTrfID_ujHpzMScYeNnGF9MleO8Qa_vUlWTBRMUhydCmpfQfDtY6eVzV1UkkEakOmOCXqMmbo-61hQ2voPj4bZRRBtCE6ZxOEXy_yiFsWHN-SxlcAgt1Oh_jQ8Li8JviCsZBOvJ35xDeYoftw2SOmycpMsAhfm49rNHA5JZhY2HI5dNWsYW1iWPoyLCjvqOVIg1W7FWojnglLbUveAS0f8tjjG4ZXPDEESprcLAS7SQAH90XPEOlQU7eRpeEgz1c3HOpE2VIz_itWXidTy=s1600))
<img width="1600" height="593" alt="image" src="https://github.com/user-attachments/assets/d43e8c4e-edfa-4e8c-9913-04a2bceb78b5" />

---

### Phase 2: DNS Resolution & Perimeter Firewall Correlation
* **Hypothesis:** If a DGA-generated domain successfully resolves to an IP address, perimeter firewall logs will reveal whether the internal host successfully established an outbound C2 session.
* **Telemetry Pivoting:** Inspected DNS server response records for `nptnsx.com` and pivoted on the resolved external IP address across firewall traffic logs.
* **Findings:**
  * **Resolved C2 IP Address:** `113.88.23.11`
  * **Firewall Action:** `accept`
  * **Destination Port:** `443` (HTTPS)
* **Analysis:** The DNS query for `nptnsx.com` resolved to `113.88.23.11`. Perimeter firewall telemetry confirmed that outbound connection attempts from internal infrastructure to `113.88.23.11` on port `443` were explicitly permitted (`accept`), allowing encrypted C2 communication to proceed unimpeded.
* **Proof of Work:**  
  ![DNS Response and Firewall Accept](.<img width="1600" height="596" alt="image" src="https://github.com/user-attachments/assets/029380bc-2af4-4454-8bea-0a8e0569a1e5" />
)

---

### Phase 3: Infrastructure Pivoting & Secondary Intrusion Vector (`CVE-2021-44228`)
* **Hypothesis:** Threat actors frequently reuse C2 and staging servers across multiple stages of an attack chain. Pivoting on `113.88.23.11` across all IDS alerts may uncover additional compromised assets.
* **Telemetry Pivoting:** Filtered all Suricata IDS telemetry by destination/related IP `113.88.23.11`.
* **Findings:**
  * **Correlated IDS Signature:** `ET EXPLOIT Apache log4j RCE Attempt - lower/upper UDP Bypass M2 (Outbound) (CVE-2021-44228)`
  * **Secondary Compromised Host IP:** `10.200.200.10`
* **Analysis:** Pivoting on the C2 IP uncovered an outbound JNDI/LDAP/UDP obfuscated Log4Shell exploitation attempt (`CVE-2021-44228`) originating from `10.200.200.10` toward `113.88.23.11`. This confirms that the threat actor's infrastructure was simultaneously supporting Virut DGA C2 callbacks (`172.16.11.11`) and active Log4j RCE exploitation/callback activity (`10.200.200.10`).


---

## 3. Indicators of Compromise (IoCs)

| Indicator Type | Value | Role / Context |
| :--- | :--- | :--- |
| **Domain** | `nptnsx.com` | Queried Virut DGA domain |
| **External IP** | `113.88.23.11` | Resolved C2 & Log4Shell callback server (`TCP/443`) |
| **Internal IP (Host 1)** | `172.16.11.11` | Source of Virut DGA DNS queries |
| **Internal IP (Host 2)** | `10.200.200.10` | Source of outbound Apache Log4j RCE callback |
| **IDS Signature 1** | `ETPRO TROJAN Possible Virut DGA NXDOMAIN Responses (com)` | Initial DNS/DGA detection alert |
| **IDS Signature 2** | `ET EXPLOIT Apache log4j RCE Attempt - lower/upper UDP Bypass M2 (Outbound) (CVE-2021-44228)` | Secondary C2 infrastructure correlation alert |

---

## 4. Containment & Remediation Recommendations
1. **Host Isolation & Forensics:** Immediately isolate `172.16.11.11` and `10.200.200.10` from the network to halt active C2 beaconing and prevent lateral movement. Acquire memory dumps and disk images for malware/persistence analysis.
2. **Perimeter & DNS Blocking:** Sinkhole `nptnsx.com` on internal DNS resolvers and add an explicit egress `DENY` rule on the perimeter firewall for `113.88.23.11`.
3. **Vulnerability Patching (`CVE-2021-44228`):** Audit all services running on `10.200.200.10` for vulnerable Apache Log4j dependencies and upgrade to version `2.17.1` or higher.
4. **Detection Engineering:** Configure automated SIEM correlation rules to alert on outbound connections following high-entropy DGA DNS resolutions, and enforce strict egress filtering on server subnets to block unauthorized outbound `TCP/443` or JNDI callback traffic.

---

## 5. Lab Verification
![HTB Threat Hunting with DNS Completion](.<img width="568" height="653" alt="Lab verification" src="https://github.com/user-attachments/assets/59b7def6-1a96-4c47-9e32-f89ee6eb5dc9" />
)
