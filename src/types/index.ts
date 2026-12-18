export type IOCType = 'IPv4' | 'IPv6' | 'Domain' | 'URL' | 'MD5' | 'SHA1' | 'SHA256';

export type ThreatType = 
  | 'Command and Control'
  | 'Ransomware'
  | 'Phishing'
  | 'Malware Drop'
  | 'Exfiltration'
  | 'Scanner'
  | 'Cryptomining'
  | 'Unknown';

export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';

export type IOCStatus = 'Active' | 'Investigating' | 'Archived' | 'False Positive';

export type UserRole = 'ADMIN' | 'SOC_ANALYST' | 'VIEWER';

export interface User {
  user_id: number;
  username: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  last_login: string;
  password_hash?: string;
}

export interface IOC {
  ioc_id: number;
  ioc_type: IOCType;
  ioc_value: string;
  threat_type: ThreatType;
  confidence: number; // 0 - 100
  severity: Severity;
  risk_score: number; // 0 - 100
  status: IOCStatus;
  source: string;
  description: string;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
  created_by?: string;
  malware_ids?: number[];
  threat_actor_ids?: number[];
  mitre_ids?: string[];
}

export interface Malware {
  malware_id: number;
  malware_name: string;
  family: string;
  description: string;
  severity: Severity;
  first_seen: string;
  last_seen: string;
  associated_ioc_count?: number;
}

export interface ThreatActor {
  actor_id: number;
  actor_name: string;
  aliases: string;
  country: string;
  motivation: string;
  description: string;
  first_seen: string;
  last_seen: string;
  status: 'Active' | 'Dormant' | 'Disrupted' | 'Unknown';
  target_sectors: string[];
}

export interface MitreTechnique {
  technique_id: string; // e.g., T1071.001
  technique_name: string;
  tactic: string; // e.g., Command and Control
  description: string;
  detection_guidance: string;
}

export type AlertSource = 'Wazuh' | 'Zeek' | 'Syslog' | 'CSV' | 'Manual';
export type AlertStatus = 'New' | 'Correlated' | 'Investigating' | 'Dismissed';

export interface Alert {
  alert_id: number;
  ioc_id?: number | null;
  incident_id?: number | null;
  source: AlertSource;
  alert_type: string;
  description: string;
  severity: Severity;
  source_ip?: string;
  destination_ip?: string;
  hostname?: string;
  timestamp: string;
  status: AlertStatus;
  raw_log?: string;
}

export type IncidentStatus = 'New' | 'Investigating' | 'Contained' | 'Resolved' | 'Closed';

export interface Incident {
  incident_id: number;
  incident_number: string;
  title: string;
  description: string;
  severity: Severity;
  status: IncidentStatus;
  assigned_to?: string;
  created_at: string;
  updated_at: string;
  closed_at?: string;
  alert_ids: number[];
  ioc_ids: number[];
  notes?: string[];
}

export interface Evidence {
  evidence_id: number;
  incident_id: number;
  evidence_type: 'PCAP' | 'Disk Image' | 'Memory Dump' | 'Log Excerpt' | 'Malware Sample' | 'Config File';
  description: string;
  file_hash: string;
  location: string;
  file_path?: string;
  collected_by: string;
  collected_at: string;
  timestamp?: string;
}

export interface TimelineEvent {
  event_id: number;
  timestamp: string;
  title: string;
  detail: string;
  ioc_referenced?: string;
  category: 'Network' | 'Host' | 'Authentication' | 'Correlation' | 'Mitigation';
}

export interface AnalystNote {
  note_id: number;
  author: string;
  timestamp: string;
  content: string;
  is_pinned?: boolean;
}

export interface AuditLog {
  log_id: number;
  user_id?: number;
  username: string;
  action: string;
  object_type: string;
  object_id: string;
  entity_type?: string;
  entity_id?: string;
  details?: string;
  ip_address: string;
  timestamp: string;
}

export interface RiskWeights {
  severity: number;      // default max 25
  confidence: number;    // default max 20
  assetCriticality: number; // default max 20
  frequency: number;     // default max 15
  mitre: number;         // default max 10
  historical: number;    // default max 10
}

export interface RiskBreakdown {
  totalScore: number;
  tier: Severity;
  factors: {
    severityPoints: number;
    severityReason: string;
    confidencePoints: number;
    confidenceReason: string;
    assetCriticalityPoints: number;
    assetReason: string;
    frequencyPoints: number;
    frequencyReason: string;
    mitrePoints: number;
    mitreReason: string;
    historicalPoints: number;
    historicalReason: string;
  };
}
