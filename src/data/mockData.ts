import { 
  Alert, 
  AuditLog, 
  Evidence, 
  Incident, 
  IOC, 
  Malware, 
  MitreTechnique, 
  ThreatActor, 
  TimelineEvent, 
  User 
} from '../types';

export const INITIAL_USERS: User[] = [
  {
    user_id: 1,
    username: 'admin_root',
    email: 'soc-admin@enterprise-defense.internal',
    full_name: 'Marcus Vance (SOC Lead)',
    role: 'ADMIN',
    is_active: true,
    last_login: '2026-09-20 19:45:12'
  },
  {
    user_id: 2,
    username: 'analyst_jchen',
    email: 'jchen@enterprise-defense.internal',
    full_name: 'Jessica Chen (Senior Analyst)',
    role: 'SOC_ANALYST',
    is_active: true,
    last_login: '2026-09-20 20:01:05'
  },
  {
    user_id: 3,
    username: 'auditor_viewer',
    email: 'audits@enterprise-defense.internal',
    full_name: 'David Okafor (SecOps Auditor)',
    role: 'VIEWER',
    is_active: true,
    last_login: '2026-09-19 14:20:00'
  }
];

export const INITIAL_MALWARE: Malware[] = [
  {
    malware_id: 1,
    malware_name: 'Cobalt Strike Beacon',
    family: 'Adversary Simulation / C2 Agent',
    description: 'Post-exploitation command-and-control framework commonly weaponized by advanced persistent threat actors for stealthy lateral movement.',
    severity: 'Critical',
    first_seen: '2024-03-11',
    last_seen: '2026-09-19',
    associated_ioc_count: 5
  },
  {
    malware_id: 2,
    malware_name: 'LockBit 3.0 (Black)',
    family: 'Ransomware-as-a-Service',
    description: 'Highly evasive multi-threaded ransomware variant utilizing anti-analysis routines, volume shadow copy deletion, and double-extortion exfiltration.',
    severity: 'Critical',
    first_seen: '2023-08-01',
    last_seen: '2026-09-18',
    associated_ioc_count: 4
  },
  {
    malware_id: 3,
    malware_name: 'RedLine Stealer',
    family: 'InfoStealer',
    description: 'Commodity infostealer harvest credentials, browser autofill, crypto wallets, and VPN authentication tokens via HTTP/REST C2 communication.',
    severity: 'High',
    first_seen: '2024-01-15',
    last_seen: '2026-09-20',
    associated_ioc_count: 3
  },
  {
    malware_id: 4,
    malware_name: 'Qakbot (Pinkslipbot)',
    family: 'Modular Banking Trojan / Loader',
    description: 'Malware family delivering secondary ransomware payloads, harvesting active session credentials and hijacking thread email conversations.',
    severity: 'High',
    first_seen: '2022-11-09',
    last_seen: '2026-09-15',
    associated_ioc_count: 3
  }
];

export const INITIAL_THREAT_ACTORS: ThreatActor[] = [
  {
    actor_id: 1,
    actor_name: 'APT29 (Cozy Bear)',
    aliases: 'Nobelium, Midnight Blizzard, The Dukes',
    country: 'Russian Federation',
    motivation: 'State-sponsored Espionage & Strategic Intelligence',
    description: 'Highly sophisticated nation-state threat group known for stealthy credential theft, supply chain compromises, and cloud token manipulation.',
    first_seen: '2015-06-12',
    last_seen: '2026-09-19',
    status: 'Active',
    target_sectors: ['Government', 'Defense', 'Financial', 'Think Tanks']
  },
  {
    actor_id: 2,
    actor_name: 'Lazarus Group (Hidden Cobra)',
    aliases: 'Zinc, Diamond Sleet, DarkSeoul',
    country: 'DPRK',
    motivation: 'Financial Theft, Crypto Heists & Espionage',
    description: 'State-sponsored threat operator conducting aggressive multi-stage intrusions targeting financial infrastructure and crypto institutions.',
    first_seen: '2014-04-18',
    last_seen: '2026-09-17',
    status: 'Active',
    target_sectors: ['Fintech', 'Cryptocurrency', 'Aerospace', 'Nuclear']
  },
  {
    actor_id: 3,
    actor_name: 'FIN7 (Carbanak Syndicate)',
    aliases: 'Sangria Tempest, Elbrus',
    country: 'Eastern Europe',
    motivation: 'Financially Motivated Cybercrime',
    description: 'Organized cybercrime group deploying malicious macros, bespoke loaders, and POS scraping malware across retail and hospitality sectors.',
    first_seen: '2016-09-01',
    last_seen: '2026-09-10',
    status: 'Active',
    target_sectors: ['Retail', 'Hospitality', 'Payment Gateways']
  },
  {
    actor_id: 4,
    actor_name: 'Volt Typhoon (Vanguard Panda)',
    aliases: 'Bronze Silhouette, Dev-0391',
    country: 'PRC',
    motivation: 'Pre-positioning on Critical National Infrastructure',
    description: 'Actor focused on living-off-the-land techniques (LOTL) and exploiting SOHO routers for covert relay routing into enterprise networks.',
    first_seen: '2021-02-14',
    last_seen: '2026-09-14',
    status: 'Active',
    target_sectors: ['Communications', 'Utilities', 'Transportation', 'Maritime']
  }
];

export const INITIAL_MITRE: MitreTechnique[] = [
  {
    technique_id: 'T1071.001',
    technique_name: 'Web Protocols (HTTP/HTTPS)',
    tactic: 'Command and Control',
    description: 'Adversaries communicate using standard web protocols to blend in with legitimate network traffic and bypass perimeter egress inspections.',
    detection_guidance: 'Monitor anomalous HTTP headers, high-entropy URI paths, beaconing interval jitter, and untrusted TLS certificates.'
  },
  {
    technique_id: 'T1105',
    technique_name: 'Ingress Tool Transfer',
    tactic: 'Command and Control',
    description: 'Adversaries transfer tools or other files from an external system into a compromised target network.',
    detection_guidance: 'Audit PowerShell Invoke-WebRequest, certutil, bitsadmin, curl, or curl.exe requests invoking external untrusted hosts.'
  },
  {
    technique_id: 'T1059.001',
    technique_name: 'PowerShell',
    tactic: 'Execution',
    description: 'Adversaries abuse PowerShell commands and scripts to execute malicious payloads, bypass script blockers, and download second-stage malware.',
    detection_guidance: 'Enable Script Block Logging (EID 4104) and inspect encoded (-enc) command arguments.'
  },
  {
    technique_id: 'T1566.001',
    technique_name: 'Spearphishing Attachment',
    tactic: 'Initial Access',
    description: 'Adversaries send targeted emails with malicious attachments (OneNote, ISO, weaponized PDF) to execute code upon opening.',
    detection_guidance: 'Inspect mail gateway quarantine logs and parent-child process relationships (e.g., outlook.exe spawning cmd.exe or powershell.exe).'
  },
  {
    technique_id: 'T1003.001',
    technique_name: 'LSASS Memory Dumping',
    tactic: 'Credential Access',
    description: 'Adversaries attempt to access Local Security Authority Subsystem Service (LSASS) memory to extract plaintext passwords and NTLM hashes.',
    detection_guidance: 'Audit Sysmon Event ID 10 (ProcessAccess) targeting lsass.exe with granted access 0x1010 or 0x1FFFFF.'
  },
  {
    technique_id: 'T1048.003',
    technique_name: 'Exfiltration Over Alternative Protocol',
    tactic: 'Exfiltration',
    description: 'Adversaries exfiltrate stolen data over protocols other than the existing command and control channel (DNS tunneling, ICMP payload).',
    detection_guidance: 'Monitor high-volume DNS TXT record lookups and anomalous external ICMP echo request byte sizes.'
  }
];

export const INITIAL_IOCS: IOC[] = [
  {
    ioc_id: 1,
    ioc_type: 'IPv4',
    ioc_value: '185.220.101.5',
    threat_type: 'Command and Control',
    confidence: 94,
    severity: 'Critical',
    risk_score: 92,
    status: 'Active',
    source: 'Zeek Correlated Telemetry',
    description: 'Active Cobalt Strike team server beacon listener identified communicating with workstation finance-ws-04.',
    first_seen: '2026-08-14 09:12:00',
    last_seen: '2026-09-20 18:35:40',
    created_at: '2026-08-14 09:15:00',
    updated_at: '2026-09-20 18:40:00',
    created_by: 'Jessica Chen',
    malware_ids: [1],
    threat_actor_ids: [1],
    mitre_ids: ['T1071.001', 'T1105']
  },
  {
    ioc_id: 2,
    ioc_type: 'Domain',
    ioc_value: 'apt-update-cloud.top',
    threat_type: 'Command and Control',
    confidence: 88,
    severity: 'Critical',
    risk_score: 86,
    status: 'Active',
    source: 'DNS Inspection / AlienVault OTX',
    description: 'Fast-flux domain hosting second-stage encrypted configuration files for Cozy Bear campaign.',
    first_seen: '2026-09-01 11:20:00',
    last_seen: '2026-09-20 16:15:10',
    created_at: '2026-09-01 12:00:00',
    updated_at: '2026-09-20 16:20:00',
    created_by: 'Marcus Vance',
    malware_ids: [1, 3],
    threat_actor_ids: [1],
    mitre_ids: ['T1071.001']
  },
  {
    ioc_id: 3,
    ioc_type: 'SHA256',
    ioc_value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    threat_type: 'Ransomware',
    confidence: 99,
    severity: 'Critical',
    risk_score: 98,
    status: 'Active',
    source: 'Wazuh Syscheck (FIM)',
    description: 'LockBit 3.0 unpacker binary hash observed executing from C:\\ProgramData\\update.exe on staging server.',
    first_seen: '2026-09-18 04:15:22',
    last_seen: '2026-09-20 11:00:00',
    created_at: '2026-09-18 04:30:00',
    updated_at: '2026-09-20 11:05:00',
    created_by: 'Jessica Chen',
    malware_ids: [2],
    threat_actor_ids: [3],
    mitre_ids: ['T1059.001', 'T1003.001']
  },
  {
    ioc_id: 4,
    ioc_type: 'IPv4',
    ioc_value: '91.240.118.172',
    threat_type: 'Exfiltration',
    confidence: 82,
    severity: 'High',
    risk_score: 78,
    status: 'Active',
    source: 'Suricata NIDS',
    description: 'Rogue staging drop server receiving multi-part compressed archives via encrypted HTTPS port 8443.',
    first_seen: '2026-09-10 14:00:00',
    last_seen: '2026-09-19 22:45:00',
    created_at: '2026-09-10 15:00:00',
    updated_at: '2026-09-19 23:00:00',
    created_by: 'Jessica Chen',
    malware_ids: [3],
    threat_actor_ids: [2],
    mitre_ids: ['T1048.003']
  },
  {
    ioc_id: 5,
    ioc_type: 'URL',
    ioc_value: 'http://auth-secure-verify.net/portal/login.php',
    threat_type: 'Phishing',
    confidence: 91,
    severity: 'High',
    risk_score: 75,
    status: 'Active',
    source: 'Wazuh Email Gateway Hook',
    description: 'Credential harvesting lure targeting Microsoft 365 executive single sign-on tokens.',
    first_seen: '2026-09-12 08:30:00',
    last_seen: '2026-09-20 12:10:00',
    created_at: '2026-09-12 09:00:00',
    updated_at: '2026-09-20 12:15:00',
    created_by: 'Marcus Vance',
    malware_ids: [],
    threat_actor_ids: [3],
    mitre_ids: ['T1566.001']
  },
  {
    ioc_id: 6,
    ioc_type: 'IPv4',
    ioc_value: '45.154.255.89',
    threat_type: 'Scanner',
    confidence: 76,
    severity: 'Medium',
    risk_score: 48,
    status: 'Active',
    source: 'Syslog Edge Firewall',
    description: 'Mass scan activity probing perimeter edge ports (445, 3389, 8080) originating from bulletproof hosting CIDR.',
    first_seen: '2026-09-15 02:11:00',
    last_seen: '2026-09-20 17:02:00',
    created_at: '2026-09-15 03:00:00',
    updated_at: '2026-09-20 17:10:00',
    created_by: 'Jessica Chen',
    malware_ids: [],
    threat_actor_ids: [],
    mitre_ids: ['T1071.001']
  },
  {
    ioc_id: 7,
    ioc_type: 'MD5',
    ioc_value: '4a5e1e4baab89f3a32518a88c31bc87f',
    threat_type: 'Malware Drop',
    confidence: 85,
    severity: 'High',
    risk_score: 72,
    status: 'Investigating',
    source: 'EDR Alert',
    description: 'Malicious payload dropper masquerading as Adobe Reader update package.',
    first_seen: '2026-09-17 16:40:00',
    last_seen: '2026-09-18 09:12:00',
    created_at: '2026-09-17 17:00:00',
    updated_at: '2026-09-18 10:00:00',
    created_by: 'Jessica Chen',
    malware_ids: [4],
    threat_actor_ids: [1],
    mitre_ids: ['T1105', 'T1059.001']
  },
  {
    ioc_id: 8,
    ioc_type: 'Domain',
    ioc_value: 'cdn-telemetry-cache.org',
    threat_type: 'Command and Control',
    confidence: 65,
    severity: 'Medium',
    risk_score: 42,
    status: 'False Positive',
    source: 'Manual Submission',
    description: 'Flagged during proxy audit, verified as internal authorized CDN staging endpoint after vendor verification.',
    first_seen: '2026-09-05 10:00:00',
    last_seen: '2026-09-14 11:30:00',
    created_at: '2026-09-05 10:30:00',
    updated_at: '2026-09-14 12:00:00',
    created_by: 'Marcus Vance',
    malware_ids: [],
    threat_actor_ids: [],
    mitre_ids: []
  }
];

export const INITIAL_ALERTS: Alert[] = [
  {
    alert_id: 101,
    ioc_id: 1,
    incident_id: 1,
    source: 'Zeek',
    alert_type: 'C2 Beacon Detection',
    description: 'Zeek conn.log detected sustained periodic HTTPS beacons to malicious IP 185.220.101.5 with interval jitter matching Cobalt Strike profiles.',
    severity: 'Critical',
    source_ip: '192.168.10.45',
    destination_ip: '185.220.101.5',
    hostname: 'finance-ws-04.corp',
    timestamp: '2026-09-20 18:35:40',
    status: 'Correlated',
    raw_log: '{"ts":1790015740.12,"uid":"CH92kO11","id.orig_h":"192.168.10.45","id.orig_p":49822,"id.resp_h":"185.220.101.5","id.resp_p":443,"proto":"tcp","service":"ssl","orig_bytes":1420,"resp_bytes":8940,"conn_state":"SF"}'
  },
  {
    alert_id: 102,
    ioc_id: 3,
    incident_id: 1,
    source: 'Wazuh',
    alert_type: 'File Integrity & Ransomware Binary Hash Match',
    description: 'Wazuh syscheck detected dropped executable matching known LockBit 3.0 hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 in C:\\ProgramData.',
    severity: 'Critical',
    source_ip: '192.168.10.45',
    destination_ip: undefined,
    hostname: 'finance-ws-04.corp',
    timestamp: '2026-09-20 18:41:12',
    status: 'Correlated',
    raw_log: '{"wazuh_rule":100204,"level":14,"description":"Known Malicious Ransomware Binary Written","agent":{"id":"004","name":"finance-ws-04"},"syscheck":{"path":"C:\\\\ProgramData\\\\update.exe","sha256_after":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}'
  },
  {
    alert_id: 103,
    ioc_id: 2,
    incident_id: 1,
    source: 'Zeek',
    alert_type: 'Suspicious DNS Request to Malicious Domain',
    description: 'Host requested resolution for apt-update-cloud.top which resolved to C2 cluster IP.',
    severity: 'High',
    source_ip: '192.168.10.45',
    destination_ip: '192.168.1.1',
    hostname: 'finance-ws-04.corp',
    timestamp: '2026-09-20 18:32:10',
    status: 'Correlated',
    raw_log: '{"ts":1790015530.4,"uid":"CD87aZ43","id.orig_h":"192.168.10.45","query":"apt-update-cloud.top","qtype_name":"A","answers":["185.220.101.5"]}'
  },
  {
    alert_id: 104,
    ioc_id: 4,
    incident_id: 2,
    source: 'Syslog',
    alert_type: 'High Volume Outbound HTTPS Flow',
    description: 'Palo Alto firewall logged 2.4 GB egress data transfer to unrecognized IP 91.240.118.172 in under 6 minutes.',
    severity: 'High',
    source_ip: '192.168.20.18',
    destination_ip: '91.240.118.172',
    hostname: 'db-replica-prod.internal',
    timestamp: '2026-09-19 22:45:00',
    status: 'Investigating',
    raw_log: 'Sep 19 22:45:00 PA-FW01 %TRAFFIC-ALLOW: src=192.168.20.18 dst=91.240.118.172 proto=TCP dport=8443 bytes_sent=2581023901 action=allow'
  },
  {
    alert_id: 105,
    ioc_id: 6,
    incident_id: null,
    source: 'Syslog',
    alert_type: 'Perimeter Port Scan Anomaly',
    description: 'Edge gateway dropped 1,200 SYN packets targeting SMB/RDP ports from known scanner 45.154.255.89.',
    severity: 'Medium',
    source_ip: '45.154.255.89',
    destination_ip: '203.0.113.50',
    hostname: 'gw-perimeter-01',
    timestamp: '2026-09-20 17:02:00',
    status: 'New',
    raw_log: 'Sep 20 17:02:00 edge-fw kernel: [DENY] IN=eth0 OUT= SRC=45.154.255.89 DST=203.0.113.50 PROTO=TCP DPT=445'
  }
];

export const INITIAL_INCIDENTS: Incident[] = [
  {
    incident_id: 1,
    incident_number: 'INC-2026-0042',
    title: 'Cobalt Strike Infiltration & LockBit 3.0 Dropper on Finance Workstation',
    description: 'Host finance-ws-04 exhibited spearphishing execution followed by active C2 beaconing to 185.220.101.5 and staging of LockBit ransomware binary.',
    severity: 'Critical',
    status: 'Investigating',
    assigned_to: 'Jessica Chen',
    created_at: '2026-09-20 18:45:00',
    updated_at: '2026-09-20 19:30:00',
    alert_ids: [101, 102, 103],
    ioc_ids: [1, 2, 3]
  },
  {
    incident_id: 2,
    incident_number: 'INC-2026-0041',
    title: 'Suspected Database Exfiltration via RedLine Stealer Gateway',
    description: 'Anomalous encrypted outbound burst of 2.4 GB from internal database replica to foreign IP 91.240.118.172.',
    severity: 'High',
    status: 'Contained',
    assigned_to: 'Marcus Vance',
    created_at: '2026-09-19 23:10:00',
    updated_at: '2026-09-20 08:20:00',
    alert_ids: [104],
    ioc_ids: [4]
  }
];

export const INITIAL_EVIDENCE: Evidence[] = [
  {
    evidence_id: 1,
    incident_id: 1,
    evidence_type: 'PCAP',
    description: 'Full packet capture of TLS handshake and beacon traffic between 192.168.10.45 and 185.220.101.5.',
    file_hash: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    location: '/vault/evidence/INC-2026-0042/beacon_capture_20260920.pcap',
    collected_by: 'Jessica Chen',
    collected_at: '2026-09-20 18:50:00'
  },
  {
    evidence_id: 2,
    incident_id: 1,
    evidence_type: 'Malware Sample',
    description: 'Preserved quarantined sample of update.exe extracted from target host RAM dump.',
    file_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    location: '/vault/malware_samples/2026/09/update.exe.sample',
    collected_by: 'Jessica Chen',
    collected_at: '2026-09-20 19:05:00'
  },
  {
    evidence_id: 3,
    incident_id: 2,
    evidence_type: 'Log Excerpt',
    description: 'Exported firewall session logs and NetFlow records detailing bytes transmitted.',
    file_hash: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
    location: '/vault/evidence/INC-2026-0041/netflow_db_exfil.json',
    collected_by: 'Marcus Vance',
    collected_at: '2026-09-20 01:15:00'
  }
];

export const INITIAL_TIMELINE: TimelineEvent[] = [
  {
    event_id: 1,
    timestamp: '2026-09-20 18:28:14',
    title: 'Phishing Email Delivered',
    detail: 'User on finance-ws-04 opened attachment Invoice_Q3_9941.iso delivering payload.',
    ioc_referenced: 'auth-secure-verify.net',
    category: 'Authentication'
  },
  {
    event_id: 2,
    timestamp: '2026-09-20 18:32:10',
    title: 'DNS Resolution of C2 Staging Domain',
    detail: 'Target machine resolved apt-update-cloud.top via internal recursive resolver.',
    ioc_referenced: 'apt-update-cloud.top',
    category: 'Network'
  },
  {
    event_id: 3,
    timestamp: '2026-09-20 18:35:40',
    title: 'C2 HTTPS Beacon Established',
    detail: 'Encrypted tunnel initiated to 185.220.101.5 over TCP port 443 with sleep time 45s.',
    ioc_referenced: '185.220.101.5',
    category: 'Correlation'
  },
  {
    event_id: 4,
    timestamp: '2026-09-20 18:41:12',
    title: 'Ransomware Dropper Staged on Disk',
    detail: 'LockBit 3.0 binary written to C:\\ProgramData\\update.exe. Wazuh FIM rule matched.',
    ioc_referenced: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    category: 'Host'
  },
  {
    event_id: 5,
    timestamp: '2026-09-20 18:45:00',
    title: 'Network Isolation Triggered',
    detail: 'Analyst Jessica Chen issued EDR host network isolation. C2 socket terminated.',
    category: 'Mitigation'
  }
];

export const INITIAL_AUDIT_LOGS: AuditLog[] = [
  {
    log_id: 1,
    user_id: 1,
    username: 'admin_root',
    action: 'USER_LOGIN',
    object_type: 'SYSTEM',
    object_id: 'SESSION-9912',
    details: 'Successful administrator authentication via MFA token.',
    ip_address: '10.0.4.15',
    timestamp: '2026-09-20 19:45:12'
  },
  {
    log_id: 2,
    user_id: 2,
    username: 'analyst_jchen',
    action: 'IOC_CORRELATION_TRIGGERED',
    object_type: 'ALERT',
    object_id: '101',
    details: 'Matched Zeek conn.log event 185.220.101.5 against active IOC database. Confidence: 94%. Risk: 92.',
    ip_address: '10.0.4.22',
    timestamp: '2026-09-20 18:35:45'
  },
  {
    log_id: 3,
    user_id: 2,
    username: 'analyst_jchen',
    action: 'INCIDENT_CREATED',
    object_type: 'INCIDENT',
    object_id: 'INC-2026-0042',
    details: 'Escalated alerts 101, 102, 103 into critical incident with LockBit and Cobalt Strike tags.',
    ip_address: '10.0.4.22',
    timestamp: '2026-09-20 18:45:00'
  },
  {
    log_id: 4,
    user_id: 2,
    username: 'analyst_jchen',
    action: 'EVIDENCE_ATTACHED',
    object_type: 'EVIDENCE',
    object_id: '1',
    details: 'Secured PCAP evidence beacon_capture_20260920.pcap with SHA256 integrity hash verification.',
    ip_address: '10.0.4.22',
    timestamp: '2026-09-20 18:50:00'
  },
  {
    log_id: 5,
    user_id: 1,
    username: 'admin_root',
    action: 'IOC_STATUS_UPDATE',
    object_type: 'IOC',
    object_id: '8',
    details: 'Changed status of cdn-telemetry-cache.org from Active to False Positive after internal validation.',
    ip_address: '10.0.4.15',
    timestamp: '2026-09-20 12:00:00'
  }
];
