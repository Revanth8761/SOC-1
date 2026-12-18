import React, { createContext, useContext, useState, useEffect } from 'react';
import {
  Alert,
  AuditLog,
  Evidence,
  Incident,
  IOC,
  Malware,
  MitreTechnique,
  RiskWeights,
  ThreatActor,
  TimelineEvent,
  User,
  UserRole
} from '../types';
import {
  INITIAL_ALERTS,
  INITIAL_AUDIT_LOGS,
  INITIAL_EVIDENCE,
  INITIAL_INCIDENTS,
  INITIAL_IOCS,
  INITIAL_MALWARE,
  INITIAL_MITRE,
  INITIAL_THREAT_ACTORS,
  INITIAL_TIMELINE,
  INITIAL_USERS
} from '../data/mockData';
import { DEFAULT_WEIGHTS } from '../utils/riskEngine';

interface SOCContextType {
  currentUser: User;
  setCurrentUser: (user: User) => void;
  users: User[];
  iocs: IOC[];
  malware: Malware[];
  threatActors: ThreatActor[];
  mitreTechniques: MitreTechnique[];
  alerts: Alert[];
  incidents: Incident[];
  evidence: Evidence[];
  timeline: TimelineEvent[];
  auditLogs: AuditLog[];
  riskWeights: RiskWeights;
  setRiskWeights: React.Dispatch<React.SetStateAction<RiskWeights>>;
  activeTab: string;
  setActiveTab: (tab: string) => void;
  selectedIOCId: number | null;
  setSelectedIOCId: (id: number | null) => void;
  selectedIncidentId: number | null;
  setSelectedIncidentId: (id: number | null) => void;
  globalSearch: string;
  setGlobalSearch: (q: string) => void;
  splQuery: string;
  setSplQuery: (q: string) => void;
  addIOC: (ioc: Omit<IOC, 'ioc_id' | 'created_at' | 'updated_at'>) => IOC;
  updateIOC: (id: number, updates: Partial<IOC>) => void;
  archiveIOC: (id: number) => void;
  deleteIOC: (id: number) => void;
  addAlert: (alert: Omit<Alert, 'alert_id' | 'timestamp'>) => Alert;
  addIncident: (incident: Omit<Incident, 'incident_id' | 'incident_number' | 'created_at' | 'updated_at'>) => Incident;
  addIncidentNote: (incidentId: number, note: string) => void;
  addUser: (user: Omit<User, 'user_id'>) => void;
  escalateAlertToIncident: (alertId: number, title: string, description: string) => Incident;
  updateIncidentStatus: (incidentId: number, status: Incident['status']) => void;
  addEvidence: (evidence: Omit<Evidence, 'evidence_id' | 'collected_at'>) => void;
  addTimelineEvent: (event: Omit<TimelineEvent, 'event_id' | 'timestamp'>) => void;
  logAuditAction: (action: string, objectType: string, objectId: string, details?: string) => void;
  resetToDefaultData: () => void;
  exportIOCCSV: () => string;
  importIOCCSV: (csvText: string) => { added: number; errors: string[] };
}

const SOCContext = createContext<SOCContextType | undefined>(undefined);

export const SOCProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [users, setUsers] = useState<User[]>(INITIAL_USERS);
  const [currentUser, setCurrentUserState] = useState<User>(INITIAL_USERS[1]); // Analyst Chen by default
  const [iocs, setIOCs] = useState<IOC[]>(() => {
    const saved = localStorage.getItem('soc_iocs');
    return saved ? JSON.parse(saved) : INITIAL_IOCS;
  });
  const [malware, setMalware] = useState<Malware[]>(() => {
    const saved = localStorage.getItem('soc_malware');
    return saved ? JSON.parse(saved) : INITIAL_MALWARE;
  });
  const [threatActors, setThreatActors] = useState<ThreatActor[]>(() => {
    const saved = localStorage.getItem('soc_threat_actors');
    return saved ? JSON.parse(saved) : INITIAL_THREAT_ACTORS;
  });
  const [mitreTechniques] = useState<MitreTechnique[]>(INITIAL_MITRE);
  const [alerts, setAlerts] = useState<Alert[]>(() => {
    const saved = localStorage.getItem('soc_alerts');
    return saved ? JSON.parse(saved) : INITIAL_ALERTS;
  });
  const [incidents, setIncidents] = useState<Incident[]>(() => {
    const saved = localStorage.getItem('soc_incidents');
    return saved ? JSON.parse(saved) : INITIAL_INCIDENTS;
  });
  const [evidence, setEvidence] = useState<Evidence[]>(() => {
    const saved = localStorage.getItem('soc_evidence');
    return saved ? JSON.parse(saved) : INITIAL_EVIDENCE;
  });
  const [timeline, setTimeline] = useState<TimelineEvent[]>(() => {
    const saved = localStorage.getItem('soc_timeline');
    return saved ? JSON.parse(saved) : INITIAL_TIMELINE;
  });
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>(() => {
    const saved = localStorage.getItem('soc_audit_logs');
    return saved ? JSON.parse(saved) : INITIAL_AUDIT_LOGS;
  });
  const [riskWeights, setRiskWeights] = useState<RiskWeights>(() => {
    const saved = localStorage.getItem('soc_risk_weights');
    return saved ? JSON.parse(saved) : DEFAULT_WEIGHTS;
  });

  const [activeTab, setActiveTab] = useState<string>('dashboard');
  const [selectedIOCId, setSelectedIOCId] = useState<number | null>(1);
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(1);
  const [globalSearch, setGlobalSearch] = useState<string>('');
  const [splQuery, setSplQuery] = useState<string>('index=* | sort -timestamp');

  // Persist to local storage
  useEffect(() => {
    localStorage.setItem('soc_iocs', JSON.stringify(iocs));
  }, [iocs]);

  useEffect(() => {
    localStorage.setItem('soc_alerts', JSON.stringify(alerts));
  }, [alerts]);

  useEffect(() => {
    localStorage.setItem('soc_incidents', JSON.stringify(incidents));
  }, [incidents]);

  useEffect(() => {
    localStorage.setItem('soc_evidence', JSON.stringify(evidence));
  }, [evidence]);

  useEffect(() => {
    localStorage.setItem('soc_audit_logs', JSON.stringify(auditLogs));
  }, [auditLogs]);

  useEffect(() => {
    localStorage.setItem('soc_risk_weights', JSON.stringify(riskWeights));
  }, [riskWeights]);

  const logAuditAction = (action: string, objectType: string, objectId: string, details?: string) => {
    const newLog: AuditLog = {
      log_id: Date.now(),
      user_id: currentUser.user_id,
      username: currentUser.username,
      action,
      object_type: objectType,
      object_id: objectId,
      details,
      ip_address: '10.0.4.22',
      timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19)
    };
    setAuditLogs(prev => [newLog, ...prev]);
  };

  const setCurrentUser = (user: User) => {
    setCurrentUserState(user);
    logAuditAction('SWITCH_PERSONA', 'USER_SESSION', String(user.user_id), `Switched active role to ${user.role} (${user.username})`);
  };

  const addIOC = (newIOCData: Omit<IOC, 'ioc_id' | 'created_at' | 'updated_at'>): IOC => {
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    const nextId = iocs.length > 0 ? Math.max(...iocs.map(i => i.ioc_id)) + 1 : 1;
    const createdIOC: IOC = {
      ...newIOCData,
      ioc_id: nextId,
      created_at: now,
      updated_at: now,
      created_by: currentUser.full_name
    };
    setIOCs(prev => [createdIOC, ...prev]);
    logAuditAction('IOC_CREATED', 'IOC', String(createdIOC.ioc_id), `Added ${createdIOC.ioc_type} IOC: ${createdIOC.ioc_value}`);
    return createdIOC;
  };

  const updateIOC = (id: number, updates: Partial<IOC>) => {
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    setIOCs(prev => prev.map(item => {
      if (item.ioc_id === id) {
        return { ...item, ...updates, updated_at: now };
      }
      return item;
    }));
    logAuditAction('IOC_UPDATED', 'IOC', String(id), `Modified parameters for IOC ID ${id}`);
  };

  const archiveIOC = (id: number) => {
    updateIOC(id, { status: 'Archived' });
    logAuditAction('IOC_ARCHIVED', 'IOC', String(id), `Set status to Archived`);
  };

  const deleteIOC = (id: number) => {
    setIOCs(prev => prev.filter(item => item.ioc_id !== id));
    logAuditAction('IOC_DELETED', 'IOC', String(id), `Removed IOC permanently`);
  };

  const addAlert = (alertData: Omit<Alert, 'alert_id' | 'timestamp'>): Alert => {
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    const nextId = alerts.length > 0 ? Math.max(...alerts.map(a => a.alert_id)) + 1 : 101;
    const createdAlert: Alert = {
      ...alertData,
      alert_id: nextId,
      timestamp: now
    };
    setAlerts(prev => [createdAlert, ...prev]);
    logAuditAction('ALERT_CREATED', 'ALERT', String(createdAlert.alert_id), `Source: ${createdAlert.source}, Severity: ${createdAlert.severity}`);
    return createdAlert;
  };

  const addIncident = (incidentData: Omit<Incident, 'incident_id' | 'incident_number' | 'created_at' | 'updated_at'>): Incident => {
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    const nextIncId = incidents.length > 0 ? Math.max(...incidents.map(i => i.incident_id)) + 1 : 1;
    const incNumber = `INC-2026-${String(nextIncId).padStart(4, '0')}`;
    const newInc: Incident = {
      ...incidentData,
      incident_id: nextIncId,
      incident_number: incNumber,
      created_at: now,
      updated_at: now,
      notes: incidentData.notes || []
    };
    setIncidents(prev => [newInc, ...prev]);
    logAuditAction('INCIDENT_CREATED', 'INCIDENT', incNumber, `Created incident: ${newInc.title}`);
    return newInc;
  };

  const addIncidentNote = (incidentId: number, note: string) => {
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    setIncidents(prev => prev.map(inc => {
      if (inc.incident_id === incidentId) {
        return {
          ...inc,
          updated_at: now,
          notes: [...(inc.notes || []), `[${now} - ${currentUser.username}] ${note}`]
        };
      }
      return inc;
    }));
    logAuditAction('NOTE_ADDED', 'INCIDENT', String(incidentId), `Added analyst log note`);
  };

  const addUser = (userData: Omit<User, 'user_id'>) => {
    const nextUserId = users.length > 0 ? Math.max(...users.map(u => u.user_id)) + 1 : 1;
    const newUser: User = {
      ...userData,
      user_id: nextUserId
    };
    setUsers(prev => [...prev, newUser]);
    logAuditAction('USER_CREATED', 'AUTH', String(nextUserId), `Provisioned user account: ${newUser.username} (${newUser.role})`);
  };

  const escalateAlertToIncident = (alertId: number, title: string, description: string): Incident => {
    const targetAlert = alerts.find(a => a.alert_id === alertId);
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    const nextIncId = incidents.length > 0 ? Math.max(...incidents.map(i => i.incident_id)) + 1 : 1;
    const incNumber = `INC-2026-${String(nextIncId).padStart(4, '0')}`;

    const newIncident: Incident = {
      incident_id: nextIncId,
      incident_number: incNumber,
      title,
      description,
      severity: targetAlert ? targetAlert.severity : 'High',
      status: 'New',
      assigned_to: currentUser.full_name,
      created_at: now,
      updated_at: now,
      alert_ids: [alertId],
      ioc_ids: targetAlert && targetAlert.ioc_id ? [targetAlert.ioc_id] : []
    };

    setIncidents(prev => [newIncident, ...prev]);
    // Link alert
    setAlerts(prev => prev.map(a => a.alert_id === alertId ? { ...a, incident_id: nextIncId, status: 'Investigating' } : a));

    logAuditAction('INCIDENT_ESCALATED', 'INCIDENT', incNumber, `Escalated alert #${alertId} into incident ${incNumber}`);
    return newIncident;
  };

  const updateIncidentStatus = (incidentId: number, status: Incident['status']) => {
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    setIncidents(prev => prev.map(inc => {
      if (inc.incident_id === incidentId) {
        return {
          ...inc,
          status,
          updated_at: now,
          closed_at: status === 'Closed' ? now : inc.closed_at
        };
      }
      return inc;
    }));
    logAuditAction('INCIDENT_STATUS_CHANGE', 'INCIDENT', String(incidentId), `Incident status updated to: ${status}`);
  };

  const addEvidence = (evidenceData: Omit<Evidence, 'evidence_id' | 'collected_at'>) => {
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    const nextId = evidence.length > 0 ? Math.max(...evidence.map(e => e.evidence_id)) + 1 : 1;
    const newEv: Evidence = {
      ...evidenceData,
      evidence_id: nextId,
      collected_at: now
    };
    setEvidence(prev => [newEv, ...prev]);
    logAuditAction('EVIDENCE_STORED', 'EVIDENCE', String(nextId), `SHA256: ${newEv.file_hash.substring(0, 12)}... for Incident #${newEv.incident_id}`);
  };

  const addTimelineEvent = (eventData: Omit<TimelineEvent, 'event_id' | 'timestamp'>) => {
    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);
    const nextId = timeline.length > 0 ? Math.max(...timeline.map(t => t.event_id)) + 1 : 1;
    const newEvt: TimelineEvent = {
      ...eventData,
      event_id: nextId,
      timestamp: now
    };
    setTimeline(prev => [...prev, newEvt]);
  };

  const exportIOCCSV = (): string => {
    const headers = ['IOC ID', 'Type', 'Value', 'Threat Type', 'Confidence', 'Severity', 'Risk Score', 'Status', 'First Seen', 'Last Seen', 'Source'];
    const rows = iocs.map(i => [
      i.ioc_id,
      i.ioc_type,
      `"${i.ioc_value}"`,
      `"${i.threat_type}"`,
      i.confidence,
      i.severity,
      i.risk_score,
      i.status,
      i.first_seen,
      i.last_seen,
      `"${i.source}"`
    ]);
    logAuditAction('EXPORT_CSV', 'IOC_COLLECTION', 'ALL', `Exported ${iocs.length} IOC records to CSV`);
    return [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
  };

  const importIOCCSV = (csvText: string): { added: number; errors: string[] } => {
    const lines = csvText.trim().split('\n');
    let addedCount = 0;
    const errors: string[] = [];

    lines.forEach((line, idx) => {
      if (idx === 0 && line.toLowerCase().includes('type')) return; // skip header
      const parts = line.split(',').map(s => s.replace(/^"|"$/g, '').trim());
      if (parts.length < 3) {
        errors.push(`Line ${idx + 1}: Insufficient columns`);
        return;
      }
      const [typeRaw, valRaw, threatTypeRaw, confRaw, sevRaw] = parts;
      try {
        addIOC({
          ioc_type: (typeRaw as any) || 'IPv4',
          ioc_value: valRaw,
          threat_type: (threatTypeRaw as any) || 'Unknown',
          confidence: Number(confRaw) || 80,
          severity: (sevRaw as any) || 'Medium',
          risk_score: 50,
          status: 'Active',
          source: 'CSV Ingestion',
          description: 'Imported via CSV batch upload',
          first_seen: new Date().toISOString().replace('T', ' ').substring(0, 19),
          last_seen: new Date().toISOString().replace('T', ' ').substring(0, 19)
        });
        addedCount++;
      } catch (err: any) {
        errors.push(`Line ${idx + 1}: ${err.message}`);
      }
    });

    logAuditAction('IMPORT_CSV', 'IOC_COLLECTION', 'BATCH', `Imported ${addedCount} IOCs with ${errors.length} errors`);
    return { added: addedCount, errors };
  };

  const resetToDefaultData = () => {
    localStorage.clear();
    setIOCs(INITIAL_IOCS);
    setAlerts(INITIAL_ALERTS);
    setIncidents(INITIAL_INCIDENTS);
    setEvidence(INITIAL_EVIDENCE);
    setTimeline(INITIAL_TIMELINE);
    setAuditLogs(INITIAL_AUDIT_LOGS);
    setRiskWeights(DEFAULT_WEIGHTS);
    logAuditAction('RESET_DATABASE', 'SYSTEM', 'DEFAULT_SEED', 'Restored pristine SOC seed dataset');
  };

  return (
    <SOCContext.Provider
      value={{
        currentUser,
        setCurrentUser,
        users,
        iocs,
        malware,
        threatActors,
        mitreTechniques,
        alerts,
        incidents,
        evidence,
        timeline,
        auditLogs,
        riskWeights,
        setRiskWeights,
        activeTab,
        setActiveTab,
        selectedIOCId,
        setSelectedIOCId,
        selectedIncidentId,
        setSelectedIncidentId,
        globalSearch,
        setGlobalSearch,
        splQuery,
        setSplQuery,
        addIOC,
        updateIOC,
        archiveIOC,
        deleteIOC,
        addAlert,
        addIncident,
        addIncidentNote,
        addUser,
        escalateAlertToIncident,
        updateIncidentStatus,
        addEvidence,
        addTimelineEvent,
        logAuditAction,
        resetToDefaultData,
        exportIOCCSV,
        importIOCCSV
      }}
    >
      {children}
    </SOCContext.Provider>
  );
};

export const useSOC = () => {
  const context = useContext(SOCContext);
  if (!context) {
    throw new Error('useSOC must be used within a SOCProvider');
  }
  return context;
};
