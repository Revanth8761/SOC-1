import React, { useState } from 'react';
import {
  BellRing,
  Search,
  Filter,
  AlertTriangle,
  FolderPlus,
  ExternalLink,
  Code2,
  CheckCircle,
  Plus,
  X,
  Server
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { Alert, AlertSource, AlertStatus, Severity } from '../types';

export const AlertManagementView: React.FC = () => {
  const {
    alerts,
    iocs,
    incidents,
    addAlert,
    escalateAlertToIncident,
    setSelectedIOCId,
    setActiveTab,
    currentUser
  } = useSOC();

  const [searchTerm, setSearchTerm] = useState('');
  const [filterSource, setFilterSource] = useState<string>('ALL');
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL');
  const [filterStatus, setFilterStatus] = useState<string>('ALL');

  // Inspection Drawer
  const [inspectingAlert, setInspectingAlert] = useState<Alert | null>(null);

  // Manual Alert Modal
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [formSource, setFormSource] = useState<AlertSource>('Manual');
  const [formType, setFormType] = useState('Suspicious Outbound Connection');
  const [formSeverity, setFormSeverity] = useState<Severity>('High');
  const [formDesc, setFormDesc] = useState('');
  const [formSrcIp, setFormSrcIp] = useState('192.168.10.45');
  const [formDstIp, setFormDstIp] = useState('185.220.101.5');
  const [formHostname, setFormHostname] = useState('workstation-hr-02');
  const [formRawLog, setFormRawLog] = useState('');

  // Escalate Modal
  const [escalatingAlert, setEscalatingAlert] = useState<Alert | null>(null);
  const [incTitle, setIncTitle] = useState('');
  const [incDesc, setIncDesc] = useState('');

  const filteredAlerts = alerts.filter(a => {
    const term = searchTerm.toLowerCase();
    if (term) {
      const matchType = a.alert_type.toLowerCase().includes(term);
      const matchDesc = a.description.toLowerCase().includes(term);
      const matchHost = (a.hostname || '').toLowerCase().includes(term);
      const matchIp = (a.source_ip || '').includes(term) || (a.destination_ip || '').includes(term);
      if (!matchType && !matchDesc && !matchHost && !matchIp) return false;
    }

    if (filterSource !== 'ALL' && a.source !== filterSource) return false;
    if (filterSeverity !== 'ALL' && a.severity !== filterSeverity) return false;
    if (filterStatus !== 'ALL' && a.status !== filterStatus) return false;

    return true;
  });

  const handleOpenEscalate = (alert: Alert) => {
    setEscalatingAlert(alert);
    setIncTitle(`Incident: ${alert.alert_type} on ${alert.hostname || 'Network'}`);
    setIncDesc(alert.description);
  };

  const handleConfirmEscalate = (e: React.FormEvent) => {
    e.preventDefault();
    if (!escalatingAlert) return;
    const createdInc = escalateAlertToIncident(escalatingAlert.alert_id, incTitle, incDesc);
    setEscalatingAlert(null);
    setActiveTab('incidents');
  };

  const handleCreateManualAlert = (e: React.FormEvent) => {
    e.preventDefault();
    // Check if dstIp or srcIp matches any IOC
    const matchedIOC = iocs.find(i => i.ioc_value === formDstIp || i.ioc_value === formSrcIp);

    addAlert({
      ioc_id: matchedIOC ? matchedIOC.ioc_id : null,
      incident_id: null,
      source: formSource,
      alert_type: formType,
      description: formDesc,
      severity: formSeverity,
      source_ip: formSrcIp,
      destination_ip: formDstIp,
      hostname: formHostname,
      status: matchedIOC ? 'Correlated' : 'New',
      raw_log: formRawLog || `Manual entry by ${currentUser.username}`
    });

    setIsAddModalOpen(false);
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
            <span>Security Alert Triage & Correlation Management</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 7
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Real-time telemetry queue ingested from Zeek, Wazuh, Syslog, CSV, and EDR agents.
          </p>
        </div>

        {currentUser.role !== 'VIEWER' && (
          <button
            onClick={() => setIsAddModalOpen(true)}
            className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs font-mono flex items-center space-x-1.5 transition-colors shadow-sm"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Create Alert</span>
          </button>
        )}
      </div>

      {/* Filter Bar */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3">
        <div className="relative md:col-span-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search alerts by type, IP, host..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div>
          <select
            value={filterSource}
            onChange={(e) => setFilterSource(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Sources</option>
            <option value="Zeek">Zeek NIDS</option>
            <option value="Wazuh">Wazuh HIDS / EDR</option>
            <option value="Syslog">Syslog Gateway</option>
            <option value="Manual">Manual</option>
          </select>
        </div>

        <div>
          <select
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>

        <div>
          <select
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Statuses</option>
            <option value="New">New (Untriaged)</option>
            <option value="Correlated">Correlated (IOC Match)</option>
            <option value="Investigating">Investigating</option>
            <option value="Dismissed">Dismissed</option>
          </select>
        </div>
      </div>

      {/* Alerts Table */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">Alert ID</th>
                <th className="py-3 px-3">Source</th>
                <th className="py-3 px-3">Alert Type</th>
                <th className="py-3 px-3">Severity</th>
                <th className="py-3 px-3">Endpoints (Src → Dst)</th>
                <th className="py-3 px-3">Hostname</th>
                <th className="py-3 px-3">Status</th>
                <th className="py-3 px-3">Timestamp</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {filteredAlerts.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-slate-500">
                    No security alerts found matching current filters.
                  </td>
                </tr>
              ) : (
                filteredAlerts.map((alert) => {
                  const linkedIOC = alert.ioc_id ? iocs.find(i => i.ioc_id === alert.ioc_id) : null;
                  const isLinkedToIncident = Boolean(alert.incident_id);

                  return (
                    <tr key={alert.alert_id} className="hover:bg-slate-800/50 transition-colors">
                      <td className="py-3 px-4 text-slate-400">#{alert.alert_id}</td>
                      <td className="py-3 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          alert.source === 'Zeek' ? 'bg-cyan-950 text-cyan-300 border border-cyan-800' :
                          alert.source === 'Wazuh' ? 'bg-purple-950 text-purple-300 border border-purple-800' :
                          'bg-slate-800 text-slate-300'
                        }`}>
                          {alert.source}
                        </span>
                      </td>
                      <td className="py-3 px-3">
                        <div className="font-bold text-slate-200">{alert.alert_type}</div>
                        <div className="text-[10px] text-slate-400 truncate max-w-[240px]" title={alert.description}>
                          {alert.description}
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          alert.severity === 'Critical' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                          alert.severity === 'High' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                          alert.severity === 'Medium' ? 'bg-blue-950 text-blue-300 border border-blue-800' :
                          'bg-slate-800 text-slate-300'
                        }`}>
                          {alert.severity}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-300 text-[11px]">
                        {alert.source_ip && alert.destination_ip ? (
                          <span>{alert.source_ip} → <strong className="text-rose-400">{alert.destination_ip}</strong></span>
                        ) : (
                          <span>{alert.source_ip || alert.destination_ip || 'Host-Level Event'}</span>
                        )}
                      </td>
                      <td className="py-3 px-3 text-slate-300">{alert.hostname || '—'}</td>
                      <td className="py-3 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          alert.status === 'Correlated' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                          alert.status === 'Investigating' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                          'bg-slate-800 text-slate-400'
                        }`}>
                          {alert.status}
                        </span>
                        {linkedIOC && (
                          <div className="text-[9px] text-cyan-400 mt-0.5">
                            IOC #{linkedIOC.ioc_id} matched
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-3 text-slate-400 text-[11px]">
                        {alert.timestamp}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="flex items-center justify-end space-x-1.5">
                          <button
                            onClick={() => setInspectingAlert(alert)}
                            className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors"
                            title="Inspect Raw Telemetry"
                          >
                            <Code2 className="w-3.5 h-3.5" />
                          </button>

                          {linkedIOC && (
                            <button
                              onClick={() => handleInvestigateIOC(linkedIOC.ioc_id)}
                              className="p-1 rounded bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 transition-colors"
                              title="Investigate IOC in Workspace"
                            >
                              <ExternalLink className="w-3.5 h-3.5" />
                            </button>
                          )}

                          {!isLinkedToIncident && currentUser.role !== 'VIEWER' && (
                            <button
                              onClick={() => handleOpenEscalate(alert)}
                              className="px-2 py-0.5 rounded bg-rose-950 hover:bg-rose-900 text-rose-300 border border-rose-800 text-[11px] font-bold transition-colors"
                              title="Escalate to Incident"
                            >
                              Escalate
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Raw Log Inspection Modal */}
      {inspectingAlert && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-2xl shadow-2xl p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100 flex items-center space-x-2">
                <span>Alert Telemetry Payload #{inspectingAlert.alert_id}</span>
                <span className="text-cyan-400">({inspectingAlert.source})</span>
              </h3>
              <button onClick={() => setInspectingAlert(null)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div>
              <span className="text-[11px] text-slate-500 uppercase block mb-1">Description</span>
              <p className="text-slate-200 bg-slate-950 p-2.5 rounded border border-slate-800">
                {inspectingAlert.description}
              </p>
            </div>

            <div>
              <span className="text-[11px] text-slate-500 uppercase block mb-1">Raw Ingested Log Record</span>
              <pre className="text-cyan-300 bg-slate-950 p-3 rounded border border-slate-800 overflow-x-auto text-[11px] whitespace-pre-wrap leading-relaxed">
                {inspectingAlert.raw_log || 'No raw log recorded.'}
              </pre>
            </div>

            <div className="flex justify-end">
              <button
                onClick={() => setInspectingAlert(null)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 hover:bg-slate-700"
              >
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Escalate to Incident Modal */}
      {escalatingAlert && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-lg shadow-2xl p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100 flex items-center space-x-2">
                <FolderPlus className="w-4 h-4 text-rose-400" />
                <span>Escalate Alert #{escalatingAlert.alert_id} to Incident</span>
              </h3>
              <button onClick={() => setEscalatingAlert(null)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleConfirmEscalate} className="space-y-3">
              <div>
                <label className="block text-slate-400 mb-1">Incident Title</label>
                <input
                  type="text"
                  required
                  value={incTitle}
                  onChange={(e) => setIncTitle(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Scope & Technical Summary</label>
                <textarea
                  rows={3}
                  required
                  value={incDesc}
                  onChange={(e) => setIncDesc(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                />
              </div>

              <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setEscalatingAlert(null)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded-lg bg-rose-600 text-slate-100 font-bold hover:bg-rose-500"
                >
                  Confirm Escalation
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Manual Alert Modal */}
      {isAddModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-lg shadow-2xl p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100">Manually Ingest Security Alert</h3>
              <button onClick={() => setIsAddModalOpen(false)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreateManualAlert} className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Source</label>
                  <select
                    value={formSource}
                    onChange={(e) => setFormSource(e.target.value as AlertSource)}
                    className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                  >
                    <option value="Zeek">Zeek</option>
                    <option value="Wazuh">Wazuh</option>
                    <option value="Syslog">Syslog</option>
                    <option value="Manual">Manual</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Severity</label>
                  <select
                    value={formSeverity}
                    onChange={(e) => setFormSeverity(e.target.value as Severity)}
                    className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Alert Type</label>
                <input
                  type="text"
                  required
                  value={formType}
                  onChange={(e) => setFormType(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Source IP</label>
                  <input
                    type="text"
                    value={formSrcIp}
                    onChange={(e) => setFormSrcIp(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Destination IP</label>
                  <input
                    type="text"
                    value={formDstIp}
                    onChange={(e) => setFormDstIp(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                  />
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Hostname</label>
                <input
                  type="text"
                  value={formHostname}
                  onChange={(e) => setFormHostname(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Description</label>
                <textarea
                  rows={2}
                  required
                  value={formDesc}
                  onChange={(e) => setFormDesc(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsAddModalOpen(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-cyan-600 text-slate-950 font-bold hover:bg-cyan-500"
                >
                  Ingest Alert
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
