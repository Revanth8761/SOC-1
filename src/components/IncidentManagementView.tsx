import React, { useState } from 'react';
import {
  FolderGit2,
  Plus,
  Search,
  MessageSquare,
  Paperclip,
  CheckCircle,
  Clock,
  User,
  AlertCircle,
  ExternalLink,
  X,
  FileText
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { Incident, IncidentStatus, Severity, Evidence } from '../types';

export const IncidentManagementView: React.FC = () => {
  const {
    incidents,
    alerts,
    iocs,
    evidence,
    currentUser,
    addIncident,
    updateIncidentStatus,
    addIncidentNote,
    addEvidence,
    setSelectedIOCId,
    setActiveTab
  } = useSOC();

  const [selectedIncId, setSelectedIncId] = useState<number>(incidents[0]?.incident_id || 1);
  const selectedIncident = incidents.find(inc => inc.incident_id === selectedIncId) || incidents[0];

  const [searchTerm, setSearchTerm] = useState('');
  const [filterStatus, setFilterStatus] = useState<string>('ALL');

  // Modals & form states
  const [isNewIncModalOpen, setIsNewIncModalOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newSeverity, setNewSeverity] = useState<Severity>('High');
  const [newAssignedTo, setNewAssignedTo] = useState(currentUser.username);

  // Note form state
  const [noteText, setNoteText] = useState('');

  // Evidence upload modal state
  const [isEvidenceModalOpen, setIsEvidenceModalOpen] = useState(false);
  const [evDesc, setEvDesc] = useState('');
  const [evType, setEvType] = useState('Network PCAP');
  const [evPath, setEvPath] = useState('/evidence/capture_20260920.pcap');
  const [evHash, setEvHash] = useState('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

  const filteredIncidents = incidents.filter(inc => {
    if (searchTerm) {
      const matchTitle = inc.title.toLowerCase().includes(searchTerm.toLowerCase());
      const matchDesc = inc.description.toLowerCase().includes(searchTerm.toLowerCase());
      if (!matchTitle && !matchDesc) return false;
    }
    if (filterStatus !== 'ALL' && inc.status !== filterStatus) return false;
    return true;
  });

  const linkedAlerts = selectedIncident
    ? alerts.filter(a => a.incident_id === selectedIncident.incident_id)
    : [];

  const linkedEvidence = selectedIncident
    ? evidence.filter(e => e.incident_id === selectedIncident.incident_id)
    : [];

  const handleCreateIncident = (e: React.FormEvent) => {
    e.preventDefault();
    addIncident({
      title: newTitle,
      description: newDesc,
      severity: newSeverity,
      status: 'New',
      assigned_to: newAssignedTo,
      notes: [`${new Date().toISOString().substring(0, 19)} - Incident opened by ${currentUser.username}`],
      alert_ids: [],
      ioc_ids: []
    });

    setNewTitle('');
    setNewDesc('');
    setIsNewIncModalOpen(false);
  };

  const handleAddNote = (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteText.trim() || !selectedIncident) return;
    addIncidentNote(selectedIncident.incident_id, noteText.trim());
    setNoteText('');
  };

  const handleAddEvidence = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedIncident) return;

    addEvidence({
      incident_id: selectedIncident.incident_id,
      evidence_type: evType as Evidence['evidence_type'],
      description: evDesc,
      location: evPath,
      file_path: evPath,
      file_hash: evHash,
      collected_by: currentUser.username
    });

    setIsEvidenceModalOpen(false);
    setEvDesc('');
  };

  const handleInvestigateIOC = (iocId: number) => {
    setSelectedIOCId(iocId);
    setActiveTab('investigation');
  };

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>Incident Response & Case Management</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 10
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            End-to-end incident lifecycle: triage, evidence chain of custody, timeline notes, containment, and closure.
          </p>
        </div>

        {currentUser.role !== 'VIEWER' && (
          <button
            onClick={() => setIsNewIncModalOpen(true)}
            className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs font-mono flex items-center space-x-1.5 transition-colors shadow-sm"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Open Incident Case</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Incident List */}
        <div className="space-y-3">
          <div className="flex gap-2">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Search incidents..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
              />
            </div>
            <select
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-2 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All</option>
              <option value="Open">Open</option>
              <option value="In Progress">In Progress</option>
              <option value="Contained">Contained</option>
              <option value="Resolved">Resolved</option>
              <option value="Closed">Closed</option>
            </select>
          </div>

          <div className="space-y-2">
            {filteredIncidents.map((inc) => {
              const isSelected = selectedIncident?.incident_id === inc.incident_id;
              const alertCount = alerts.filter(a => a.incident_id === inc.incident_id).length;

              return (
                <div
                  key={inc.incident_id}
                  onClick={() => setSelectedIncId(inc.incident_id)}
                  className={`p-3.5 rounded-xl border transition-all cursor-pointer font-mono text-xs ${
                    isSelected
                      ? 'bg-slate-900 border-cyan-500/60 shadow-lg shadow-cyan-950/30'
                      : 'bg-slate-900/60 border-slate-800 hover:border-slate-700 hover:bg-slate-900'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-slate-500 text-[11px]">INC-#{inc.incident_id}</span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                      inc.severity === 'Critical' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                      inc.severity === 'High' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                      'bg-slate-800 text-slate-300'
                    }`}>
                      {inc.severity}
                    </span>
                  </div>

                  <h3 className="font-bold text-slate-200 mt-1 truncate">{inc.title}</h3>

                  <div className="flex items-center justify-between text-[11px] text-slate-400 mt-2">
                    <span className="flex items-center space-x-1">
                      <User className="w-3 h-3 text-cyan-400" />
                      <span>{inc.assigned_to}</span>
                    </span>
                    <span className={`px-1.5 py-0.2 rounded text-[10px] ${
                      inc.status === 'New' ? 'bg-rose-950 text-rose-300' :
                      inc.status === 'Investigating' ? 'bg-amber-950 text-amber-300' :
                      inc.status === 'Contained' ? 'bg-cyan-950 text-cyan-300' :
                      'bg-slate-800 text-slate-400'
                    }`}>
                      {inc.status}
                    </span>
                  </div>

                  <div className="text-[10px] text-slate-500 mt-1.5 pt-1.5 border-t border-slate-800 flex justify-between">
                    <span>{inc.created_at.split(' ')[0]}</span>
                    <span>{alertCount} Correlated Alerts</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right Column: Active Incident Details & Workflow */}
        <div className="lg:col-span-2">
          {selectedIncident ? (
            <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-5 font-mono text-xs">
              {/* Header & Status Control */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-4 gap-3">
                <div>
                  <div className="flex items-center space-x-2">
                    <span className="text-slate-500 font-bold">CASE-#{selectedIncident.incident_id}</span>
                    <h2 className="text-base font-bold text-slate-100">{selectedIncident.title}</h2>
                  </div>
                  <span className="text-slate-400 text-[11px] block mt-1">
                    Assigned Analyst: <strong className="text-slate-200">{selectedIncident.assigned_to}</strong> • Opened: {selectedIncident.created_at}
                  </span>
                </div>

                <div className="flex items-center space-x-2">
                  <span className="text-slate-400 text-[11px]">Lifecycle:</span>
                  <select
                    value={selectedIncident.status}
                    disabled={currentUser.role === 'VIEWER'}
                    onChange={(e) => updateIncidentStatus(selectedIncident.incident_id, e.target.value as IncidentStatus)}
                    className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1 text-slate-200 font-bold focus:outline-none focus:border-cyan-500"
                  >
                    <option value="Open">Open</option>
                    <option value="In Progress">In Progress</option>
                    <option value="Contained">Contained</option>
                    <option value="Resolved">Resolved</option>
                    <option value="Closed">Closed</option>
                  </select>
                </div>
              </div>

              {/* Description */}
              <div>
                <h3 className="text-[11px] text-slate-400 uppercase font-bold mb-1">
                  Incident Scope & Overview
                </h3>
                <p className="bg-slate-950 p-3 rounded-lg border border-slate-800 text-slate-300 leading-relaxed">
                  {selectedIncident.description}
                </p>
              </div>

              {/* Correlated Alerts In This Incident */}
              <div>
                <h3 className="text-[11px] text-slate-400 uppercase font-bold mb-2 flex items-center justify-between">
                  <span>Correlated Security Alerts ({linkedAlerts.length})</span>
                </h3>

                {linkedAlerts.length === 0 ? (
                  <div className="p-4 bg-slate-950 rounded-lg border border-slate-800 text-center text-slate-500">
                    No alerts linked to this incident.
                  </div>
                ) : (
                  <div className="bg-slate-950 rounded-lg border border-slate-800 overflow-hidden divide-y divide-slate-800/80">
                    {linkedAlerts.map(alert => (
                      <div key={alert.alert_id} className="p-2.5 flex items-center justify-between hover:bg-slate-900">
                        <div>
                          <div className="font-bold text-slate-200">{alert.alert_type} ({alert.source})</div>
                          <div className="text-[10px] text-slate-400">
                            {alert.source_ip} → {alert.destination_ip} ({alert.hostname})
                          </div>
                        </div>
                        <div className="flex items-center space-x-2">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            alert.severity === 'Critical' ? 'bg-rose-950 text-rose-300' : 'bg-slate-800 text-slate-300'
                          }`}>
                            {alert.severity}
                          </span>
                          {alert.ioc_id && (
                            <button
                              onClick={() => handleInvestigateIOC(alert.ioc_id!)}
                              className="px-2 py-0.5 bg-cyan-950 text-cyan-300 border border-cyan-800 rounded text-[10px]"
                            >
                              IOC #{alert.ioc_id}
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Evidence Chain of Custody */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <h3 className="text-[11px] text-slate-400 uppercase font-bold flex items-center space-x-1.5">
                    <Paperclip className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Evidence & Forensic Artifacts ({linkedEvidence.length})</span>
                  </h3>

                  {currentUser.role !== 'VIEWER' && (
                    <button
                      onClick={() => setIsEvidenceModalOpen(true)}
                      className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-[10px] border border-slate-700 flex items-center space-x-1"
                    >
                      <Plus className="w-3 h-3" />
                      <span>Attach Artifact</span>
                    </button>
                  )}
                </div>

                {linkedEvidence.length === 0 ? (
                  <div className="p-4 bg-slate-950 rounded-lg border border-slate-800 text-center text-slate-500">
                    No forensic artifacts attached yet.
                  </div>
                ) : (
                  <div className="bg-slate-950 rounded-lg border border-slate-800 divide-y divide-slate-800/80">
                    {linkedEvidence.map(ev => (
                      <div key={ev.evidence_id} className="p-3 space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="font-bold text-slate-200">{ev.evidence_type}</span>
                          <span className="text-[10px] text-slate-500">By {ev.collected_by} at {ev.collected_at || ev.timestamp}</span>
                        </div>
                        <p className="text-slate-300 text-[11px]">{ev.description}</p>
                        <div className="text-[10px] text-slate-500 truncate">
                          File: {ev.location || ev.file_path} • SHA256: <span className="text-cyan-400 font-mono">{ev.file_hash}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Timeline Notes & Activity Log */}
              <div>
                <h3 className="text-[11px] text-slate-400 uppercase font-bold mb-2 flex items-center space-x-1.5">
                  <Clock className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Investigation Timeline Notes</span>
                </h3>

                <div className="bg-slate-950 rounded-lg border border-slate-800 p-3 space-y-2 max-h-48 overflow-y-auto mb-3">
                  {(selectedIncident.notes || []).map((note: string, idx: number) => (
                    <div key={idx} className="p-2 rounded bg-slate-900 border border-slate-800/80 text-slate-300 text-[11px]">
                      {note}
                    </div>
                  ))}
                </div>

                {currentUser.role !== 'VIEWER' && (
                  <form onSubmit={handleAddNote} className="flex gap-2">
                    <input
                      type="text"
                      placeholder="Add investigation timeline entry or containment action..."
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500"
                    />
                    <button
                      type="submit"
                      className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold rounded-lg transition-colors"
                    >
                      Log Note
                    </button>
                  </form>
                )}
              </div>
            </div>
          ) : (
            <div className="p-8 text-center text-slate-500 font-mono text-xs">
              Select an incident from the list.
            </div>
          )}
        </div>
      </div>

      {/* New Incident Modal */}
      {isNewIncModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-lg shadow-2xl p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100">Create New Incident Case</h3>
              <button onClick={() => setIsNewIncModalOpen(false)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreateIncident} className="space-y-3">
              <div>
                <label className="block text-slate-400 mb-1">Incident Title</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Active C2 Beaconing to Suspicious IP"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Severity</label>
                  <select
                    value={newSeverity}
                    onChange={(e) => setNewSeverity(e.target.value as Severity)}
                    className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Assigned Analyst</label>
                  <input
                    type="text"
                    value={newAssignedTo}
                    onChange={(e) => setNewAssignedTo(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                  />
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Scope & Description</label>
                <textarea
                  rows={3}
                  required
                  placeholder="Details regarding hosts affected, alerts grouped, potential adversary..."
                  value={newDesc}
                  onChange={(e) => setNewDesc(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsNewIncModalOpen(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-cyan-600 text-slate-950 font-bold hover:bg-cyan-500"
                >
                  Open Case
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Attach Evidence Modal */}
      {isEvidenceModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-lg shadow-2xl p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100">Attach Forensic Evidence Artifact</h3>
              <button onClick={() => setIsEvidenceModalOpen(false)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleAddEvidence} className="space-y-3">
              <div>
                <label className="block text-slate-400 mb-1">Artifact Classification</label>
                <select
                  value={evType}
                  onChange={(e) => setEvType(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                >
                  <option value="Network PCAP">Network PCAP</option>
                  <option value="Memory Dump">Memory Dump / Volatility Artifact</option>
                  <option value="Disk Image File">Disk Image File / Log Archive</option>
                  <option value="EDR Process Tree">EDR Process Tree JSON</option>
                  <option value="Threat Intel Report">Threat Intel Report PDF</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Description</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Wireshark PCAP of outbound TLS handshake to C2"
                  value={evDesc}
                  onChange={(e) => setEvDesc(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Storage Path</label>
                <input
                  type="text"
                  required
                  value={evPath}
                  onChange={(e) => setEvPath(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Cryptographic Hash (SHA256)</label>
                <input
                  type="text"
                  required
                  value={evHash}
                  onChange={(e) => setEvHash(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsEvidenceModalOpen(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-cyan-600 text-slate-950 font-bold hover:bg-cyan-500"
                >
                  Store Evidence Record
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
