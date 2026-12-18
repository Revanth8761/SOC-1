import React, { useState } from 'react';
import {
  Search,
  Plus,
  Filter,
  Download,
  Upload,
  Archive,
  Trash2,
  Edit,
  ExternalLink,
  CheckCircle2,
  AlertCircle,
  X,
  FileSpreadsheet
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { IOC, IOCType, IOCStatus, Severity, ThreatType } from '../types';
import { defangIOC, normalizeIOC } from '../utils/normalizer';
import { calculateExplainableRiskScore } from '../utils/riskEngine';

export const IOCManagementView: React.FC = () => {
  const {
    iocs,
    malware,
    threatActors,
    mitreTechniques,
    alerts,
    incidents,
    addIOC,
    updateIOC,
    archiveIOC,
    deleteIOC,
    setSelectedIOCId,
    setActiveTab,
    exportIOCCSV,
    importIOCCSV,
    currentUser
  } = useSOC();

  // Search & Filters State
  const [searchTerm, setSearchTerm] = useState('');
  const [filterType, setFilterType] = useState<string>('ALL');
  const [filterThreat, setFilterThreat] = useState<string>('ALL');
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL');
  const [filterStatus, setFilterStatus] = useState<string>('ALL');
  const [minConfidence, setMinConfidence] = useState<number>(0);

  // Modal State
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [editingIOC, setEditingIOC] = useState<IOC | null>(null);
  const [isImportModalOpen, setIsImportModalOpen] = useState(false);
  const [csvInput, setCsvInput] = useState('');
  const [importNotice, setImportNotice] = useState<string | null>(null);

  // Form State for Add / Edit
  const [formValue, setFormValue] = useState('');
  const [formType, setFormType] = useState<IOCType>('IPv4');
  const [formThreatType, setFormThreatType] = useState<ThreatType>('Command and Control');
  const [formConfidence, setFormConfidence] = useState<number>(85);
  const [formSeverity, setFormSeverity] = useState<Severity>('High');
  const [formStatus, setFormStatus] = useState<IOCStatus>('Active');
  const [formSource, setFormSource] = useState('Analyst Manual Entry');
  const [formDesc, setFormDesc] = useState('');
  const [formNormError, setFormNormError] = useState<string | null>(null);
  const [selectedMalwareIds, setSelectedMalwareIds] = useState<number[]>([]);
  const [selectedActorIds, setSelectedActorIds] = useState<number[]>([]);
  const [selectedMitreIds, setSelectedMitreIds] = useState<string[]>([]);

  // Filter Logic
  const filteredIOCs = iocs.filter((ioc) => {
    const term = searchTerm.toLowerCase().trim();
    if (term) {
      const matchVal = ioc.ioc_value.toLowerCase().includes(term);
      const matchType = ioc.ioc_type.toLowerCase().includes(term);
      const matchThreat = ioc.threat_type.toLowerCase().includes(term);
      const matchDesc = (ioc.description || '').toLowerCase().includes(term);
      if (!matchVal && !matchType && !matchThreat && !matchDesc) return false;
    }

    if (filterType !== 'ALL' && ioc.ioc_type !== filterType) return false;
    if (filterThreat !== 'ALL' && ioc.threat_type !== filterThreat) return false;
    if (filterSeverity !== 'ALL' && ioc.severity !== filterSeverity) return false;
    if (filterStatus !== 'ALL' && ioc.status !== filterStatus) return false;
    if (ioc.confidence < minConfidence) return false;

    return true;
  });

  const handleOpenAdd = () => {
    setEditingIOC(null);
    setFormValue('');
    setFormType('IPv4');
    setFormThreatType('Command and Control');
    setFormConfidence(85);
    setFormSeverity('High');
    setFormStatus('Active');
    setFormSource('Analyst Manual Entry');
    setFormDesc('');
    setFormNormError(null);
    setSelectedMalwareIds([]);
    setSelectedActorIds([]);
    setSelectedMitreIds([]);
    setIsAddModalOpen(true);
  };

  const handleOpenEdit = (ioc: IOC) => {
    setEditingIOC(ioc);
    setFormValue(ioc.ioc_value);
    setFormType(ioc.ioc_type);
    setFormThreatType(ioc.threat_type);
    setFormConfidence(ioc.confidence);
    setFormSeverity(ioc.severity);
    setFormStatus(ioc.status);
    setFormSource(ioc.source);
    setFormDesc(ioc.description || '');
    setFormNormError(null);
    setSelectedMalwareIds(ioc.malware_ids || []);
    setSelectedActorIds(ioc.threat_actor_ids || []);
    setSelectedMitreIds(ioc.mitre_ids || []);
    setIsAddModalOpen(true);
  };

  const handleSaveIOC = (e: React.FormEvent) => {
    e.preventDefault();
    const norm = normalizeIOC(formValue, formType);
    if (!norm.isValid) {
      setFormNormError(norm.error || 'Invalid IOC format');
      return;
    }

    const now = new Date().toISOString().replace('T', ' ').substring(0, 19);

    // Dynamic Risk Score calculation
    const dummyIOC: IOC = {
      ioc_id: editingIOC ? editingIOC.ioc_id : 0,
      ioc_type: norm.type || formType,
      ioc_value: norm.normalizedValue,
      threat_type: formThreatType,
      confidence: formConfidence,
      severity: formSeverity,
      risk_score: 0,
      status: formStatus,
      source: formSource,
      description: formDesc,
      first_seen: editingIOC ? editingIOC.first_seen : now,
      last_seen: now,
      created_at: now,
      updated_at: now,
      malware_ids: selectedMalwareIds,
      threat_actor_ids: selectedActorIds,
      mitre_ids: selectedMitreIds
    };

    const calculatedRisk = calculateExplainableRiskScore({
      ioc: dummyIOC,
      assetRole: 'Internal Server',
      recentAlertCount: 1,
      hasActiveCampaign: selectedActorIds.length > 0
    });

    if (editingIOC) {
      updateIOC(editingIOC.ioc_id, {
        ioc_type: norm.type || formType,
        ioc_value: norm.normalizedValue,
        threat_type: formThreatType,
        confidence: formConfidence,
        severity: formSeverity,
        risk_score: calculatedRisk.totalScore,
        status: formStatus,
        source: formSource,
        description: formDesc,
        last_seen: now,
        malware_ids: selectedMalwareIds,
        threat_actor_ids: selectedActorIds,
        mitre_ids: selectedMitreIds
      });
    } else {
      addIOC({
        ioc_type: norm.type || formType,
        ioc_value: norm.normalizedValue,
        threat_type: formThreatType,
        confidence: formConfidence,
        severity: formSeverity,
        risk_score: calculatedRisk.totalScore,
        status: formStatus,
        source: formSource,
        description: formDesc,
        first_seen: now,
        last_seen: now,
        malware_ids: selectedMalwareIds,
        threat_actor_ids: selectedActorIds,
        mitre_ids: selectedMitreIds
      });
    }

    setIsAddModalOpen(false);
  };

  const handleExportCSV = () => {
    const csvData = exportIOCCSV();
    const blob = new Blob([csvData], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.setAttribute('href', url);
    link.setAttribute('download', `soc_iocs_export_${new Date().toISOString().split('T')[0]}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleImportCSVSubmit = () => {
    if (!csvInput.trim()) return;
    const res = importIOCCSV(csvInput);
    setImportNotice(`Imported ${res.added} IOCs successfully. ${res.errors.length > 0 ? `Errors: ${res.errors.join(', ')}` : ''}`);
    setCsvInput('');
    setTimeout(() => {
      setIsImportModalOpen(false);
      setImportNotice(null);
    }, 2000);
  };

  const handleInvestigate = (id: number) => {
    setSelectedIOCId(id);
    setActiveTab('investigation');
  };

  const isReadOnly = currentUser.role === 'VIEWER';

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto">
      {/* Header Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>Indicator of Compromise (IOC) Management</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 2
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Normalized relational repository for IPs, Domains, URLs, and File Hashes (MD5, SHA1, SHA256).
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={handleExportCSV}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono flex items-center space-x-1.5 transition-colors border border-slate-700"
            title="Export full IOC table to CSV"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV</span>
          </button>

          {!isReadOnly && (
            <>
              <button
                onClick={() => setIsImportModalOpen(true)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono flex items-center space-x-1.5 transition-colors border border-slate-700"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Import CSV</span>
              </button>

              <button
                onClick={handleOpenAdd}
                className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs font-mono flex items-center space-x-1.5 transition-colors shadow-sm"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Indicator</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Search & Filter Bar */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 space-y-3">
        <div className="grid grid-cols-1 md:grid-cols-6 gap-3">
          {/* Main Search Input */}
          <div className="md:col-span-2 relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search exact / partial IOC, description..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 font-mono focus:outline-none focus:border-cyan-500"
            />
          </div>

          {/* Type Filter */}
          <div>
            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Types</option>
              <option value="IPv4">IPv4</option>
              <option value="IPv6">IPv6</option>
              <option value="Domain">Domain</option>
              <option value="URL">URL</option>
              <option value="MD5">MD5</option>
              <option value="SHA1">SHA1</option>
              <option value="SHA256">SHA256</option>
            </select>
          </div>

          {/* Threat Type Filter */}
          <div>
            <select
              value={filterThreat}
              onChange={(e) => setFilterThreat(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Threats</option>
              <option value="Command and Control">Command and Control</option>
              <option value="Ransomware">Ransomware</option>
              <option value="Phishing">Phishing</option>
              <option value="Malware Drop">Malware Drop</option>
              <option value="Exfiltration">Exfiltration</option>
              <option value="Scanner">Scanner</option>
            </select>
          </div>

          {/* Severity Filter */}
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

          {/* Status Filter */}
          <div>
            <select
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            >
              <option value="ALL">All Statuses</option>
              <option value="Active">Active</option>
              <option value="Investigating">Investigating</option>
              <option value="Archived">Archived</option>
              <option value="False Positive">False Positive</option>
            </select>
          </div>
        </div>

        {/* Filter Indicators Strip */}
        <div className="flex items-center justify-between text-xs text-slate-400 pt-1 border-t border-slate-800/80">
          <div className="flex items-center space-x-2">
            <span>Showing {filteredIOCs.length} of {iocs.length} records</span>
            {(searchTerm || filterType !== 'ALL' || filterThreat !== 'ALL' || filterSeverity !== 'ALL' || filterStatus !== 'ALL') && (
              <button
                onClick={() => {
                  setSearchTerm('');
                  setFilterType('ALL');
                  setFilterThreat('ALL');
                  setFilterSeverity('ALL');
                  setFilterStatus('ALL');
                }}
                className="text-cyan-400 hover:underline text-[11px] font-mono ml-2"
              >
                Reset filters
              </button>
            )}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            Storage Engine: Normalized MySQL `iocs` Table
          </div>
        </div>
      </div>

      {/* Main IOC Table */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/90 text-slate-400 font-mono text-[11px] uppercase tracking-wider border-b border-slate-800">
              <tr>
                <th className="py-3 px-4">IOC ID</th>
                <th className="py-3 px-4">Indicator Value</th>
                <th className="py-3 px-3">Type</th>
                <th className="py-3 px-3">Threat Type</th>
                <th className="py-3 px-3">Conf.</th>
                <th className="py-3 px-3">Severity</th>
                <th className="py-3 px-3">Risk</th>
                <th className="py-3 px-3">Associated Intel</th>
                <th className="py-3 px-3">Status</th>
                <th className="py-3 px-3">Last Seen</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 font-mono">
              {filteredIOCs.length === 0 ? (
                <tr>
                  <td colSpan={11} className="py-8 text-center text-slate-500">
                    No indicators match the selected criteria.
                  </td>
                </tr>
              ) : (
                filteredIOCs.map((ioc) => {
                  const linkedMalware = malware.filter(m => ioc.malware_ids?.includes(m.malware_id));
                  const linkedActors = threatActors.filter(a => ioc.threat_actor_ids?.includes(a.actor_id));
                  const linkedAlerts = alerts.filter(a => a.ioc_id === ioc.ioc_id);

                  return (
                    <tr key={ioc.ioc_id} className="hover:bg-slate-800/50 transition-colors group">
                      <td className="py-3 px-4 text-slate-500">#{ioc.ioc_id}</td>
                      <td className="py-3 px-4 font-bold">
                        <div className="flex flex-col">
                          <span
                            onClick={() => handleInvestigate(ioc.ioc_id)}
                            className="text-cyan-300 hover:text-cyan-200 cursor-pointer truncate max-w-[280px]"
                            title={ioc.ioc_value}
                          >
                            {ioc.ioc_type === 'Domain' || ioc.ioc_type === 'URL' ? defangIOC(ioc.ioc_value) : ioc.ioc_value}
                          </span>
                          {ioc.description && (
                            <span className="text-[10px] text-slate-400 font-normal truncate max-w-[280px]">
                              {ioc.description}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-3 text-slate-300">
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] font-bold">
                          {ioc.ioc_type}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-300">{ioc.threat_type}</td>
                      <td className="py-3 px-3 text-slate-400">{ioc.confidence}%</td>
                      <td className="py-3 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          ioc.severity === 'Critical' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                          ioc.severity === 'High' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                          ioc.severity === 'Medium' ? 'bg-blue-950 text-blue-300 border border-blue-800' :
                          'bg-slate-800 text-slate-300'
                        }`}>
                          {ioc.severity}
                        </span>
                      </td>
                      <td className="py-3 px-3">
                        <span className="text-cyan-400 font-bold">{ioc.risk_score}</span>
                        <span className="text-[10px] text-slate-500">/100</span>
                      </td>
                      <td className="py-3 px-3">
                        <div className="flex flex-wrap gap-1 max-w-[180px]">
                          {linkedMalware.map(m => (
                            <span key={m.malware_id} className="text-[10px] px-1 py-0.2 rounded bg-purple-950 text-purple-300 border border-purple-800 truncate" title={m.malware_name}>
                              {m.malware_name.split(' ')[0]}
                            </span>
                          ))}
                          {linkedActors.map(a => (
                            <span key={a.actor_id} className="text-[10px] px-1 py-0.2 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 truncate" title={a.actor_name}>
                              {a.actor_name.split(' ')[0]}
                            </span>
                          ))}
                          {linkedAlerts.length > 0 && (
                            <span className="text-[10px] px-1 py-0.2 rounded bg-rose-950 text-rose-300 border border-rose-800">
                              {linkedAlerts.length} Alerts
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          ioc.status === 'Active' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                          ioc.status === 'Investigating' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                          ioc.status === 'False Positive' ? 'bg-blue-950 text-blue-300 border border-blue-800' :
                          'bg-slate-800 text-slate-400'
                        }`}>
                          {ioc.status}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-400 text-[11px]">
                        {ioc.last_seen.split(' ')[0]}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="flex items-center justify-end space-x-1.5">
                          <button
                            onClick={() => handleInvestigate(ioc.ioc_id)}
                            className="p-1 rounded bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 transition-colors"
                            title="Investigate IOC Dossier"
                          >
                            <ExternalLink className="w-3.5 h-3.5" />
                          </button>

                          {!isReadOnly && (
                            <>
                              <button
                                onClick={() => handleOpenEdit(ioc)}
                                className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors"
                                title="Edit parameters"
                              >
                                <Edit className="w-3.5 h-3.5" />
                              </button>

                              {ioc.status !== 'Archived' ? (
                                <button
                                  onClick={() => archiveIOC(ioc.ioc_id)}
                                  className="p-1 rounded bg-slate-800 hover:bg-amber-950 text-slate-400 hover:text-amber-300 border border-slate-700 transition-colors"
                                  title="Archive IOC"
                                >
                                  <Archive className="w-3.5 h-3.5" />
                                </button>
                              ) : (
                                <button
                                  onClick={() => deleteIOC(ioc.ioc_id)}
                                  className="p-1 rounded bg-slate-800 hover:bg-rose-950 text-slate-400 hover:text-rose-300 border border-slate-700 transition-colors"
                                  title="Delete permanently"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </button>
                              )}
                            </>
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

      {/* Add / Edit IOC Modal */}
      {isAddModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 overflow-y-auto">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-2xl shadow-2xl overflow-hidden my-8">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <h3 className="text-sm font-mono font-bold text-slate-100 flex items-center space-x-2">
                <span>{editingIOC ? 'Edit Indicator of Compromise' : 'Add New Indicator of Compromise'}</span>
              </h3>
              <button
                onClick={() => setIsAddModalOpen(false)}
                className="text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSaveIOC} className="p-5 space-y-4 text-xs font-mono">
              {/* Type and Value */}
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">IOC Type</label>
                  <select
                    value={formType}
                    onChange={(e) => setFormType(e.target.value as IOCType)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                  >
                    <option value="IPv4">IPv4</option>
                    <option value="IPv6">IPv6</option>
                    <option value="Domain">Domain</option>
                    <option value="URL">URL</option>
                    <option value="MD5">MD5</option>
                    <option value="SHA1">SHA1</option>
                    <option value="SHA256">SHA256</option>
                  </select>
                </div>

                <div className="col-span-2">
                  <label className="block text-slate-400 mb-1">
                    IOC Value (Supports defanged syntax like hxxp, [.])
                  </label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. 185.220.101.5 or evil[.]top"
                    value={formValue}
                    onChange={(e) => {
                      setFormValue(e.target.value);
                      setFormNormError(null);
                    }}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                  />
                  {formNormError && (
                    <p className="text-[10px] text-rose-400 mt-1 flex items-center space-x-1">
                      <AlertCircle className="w-3 h-3 inline" />
                      <span>{formNormError}</span>
                    </p>
                  )}
                </div>
              </div>

              {/* Threat Type & Source */}
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Threat Classification</label>
                  <select
                    value={formThreatType}
                    onChange={(e) => setFormThreatType(e.target.value as ThreatType)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                  >
                    <option value="Command and Control">Command and Control</option>
                    <option value="Ransomware">Ransomware</option>
                    <option value="Phishing">Phishing</option>
                    <option value="Malware Drop">Malware Drop</option>
                    <option value="Exfiltration">Exfiltration</option>
                    <option value="Scanner">Scanner</option>
                    <option value="Cryptomining">Cryptomining</option>
                    <option value="Unknown">Unknown</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-400 mb-1">Intelligence Source</label>
                  <input
                    type="text"
                    value={formSource}
                    onChange={(e) => setFormSource(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                  />
                </div>
              </div>

              {/* Confidence, Severity, Status */}
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Confidence ({formConfidence}%)</label>
                  <input
                    type="range"
                    min="0"
                    max="100"
                    value={formConfidence}
                    onChange={(e) => setFormConfidence(Number(e.target.value))}
                    className="w-full accent-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-slate-400 mb-1">Severity</label>
                  <select
                    value={formSeverity}
                    onChange={(e) => setFormSeverity(e.target.value as Severity)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-400 mb-1">Lifecycle Status</label>
                  <select
                    value={formStatus}
                    onChange={(e) => setFormStatus(e.target.value as IOCStatus)}
                    className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                  >
                    <option value="Active">Active</option>
                    <option value="Investigating">Investigating</option>
                    <option value="Archived">Archived</option>
                    <option value="False Positive">False Positive</option>
                  </select>
                </div>
              </div>

              {/* Associations: Malware & Actors */}
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Associate Malware Family</label>
                  <div className="bg-slate-950 border border-slate-700 rounded-lg p-2 max-h-24 overflow-y-auto space-y-1">
                    {malware.map(m => (
                      <label key={m.malware_id} className="flex items-center space-x-2 text-slate-300 text-[11px] cursor-pointer">
                        <input
                          type="checkbox"
                          checked={selectedMalwareIds.includes(m.malware_id)}
                          onChange={(e) => {
                            if (e.target.checked) setSelectedMalwareIds(prev => [...prev, m.malware_id]);
                            else setSelectedMalwareIds(prev => prev.filter(id => id !== m.malware_id));
                          }}
                          className="accent-cyan-500"
                        />
                        <span>{m.malware_name}</span>
                      </label>
                    ))}
                  </div>
                </div>

                <div>
                  <label className="block text-slate-400 mb-1">Associate Threat Actor</label>
                  <div className="bg-slate-950 border border-slate-700 rounded-lg p-2 max-h-24 overflow-y-auto space-y-1">
                    {threatActors.map(a => (
                      <label key={a.actor_id} className="flex items-center space-x-2 text-slate-300 text-[11px] cursor-pointer">
                        <input
                          type="checkbox"
                          checked={selectedActorIds.includes(a.actor_id)}
                          onChange={(e) => {
                            if (e.target.checked) setSelectedActorIds(prev => [...prev, a.actor_id]);
                            else setSelectedActorIds(prev => prev.filter(id => id !== a.actor_id));
                          }}
                          className="accent-cyan-500"
                        />
                        <span>{a.actor_name}</span>
                      </label>
                    ))}
                  </div>
                </div>
              </div>

              {/* MITRE Techniques */}
              <div>
                <label className="block text-slate-400 mb-1">Associate MITRE ATT&CK Techniques</label>
                <div className="bg-slate-950 border border-slate-700 rounded-lg p-2 max-h-24 overflow-y-auto grid grid-cols-2 gap-1">
                  {mitreTechniques.map(mt => (
                    <label key={mt.technique_id} className="flex items-center space-x-2 text-slate-300 text-[11px] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={selectedMitreIds.includes(mt.technique_id)}
                        onChange={(e) => {
                          if (e.target.checked) setSelectedMitreIds(prev => [...prev, mt.technique_id]);
                          else setSelectedMitreIds(prev => prev.filter(id => id !== mt.technique_id));
                        }}
                        className="accent-cyan-500"
                      />
                      <span>{mt.technique_id}: {mt.technique_name}</span>
                    </label>
                  ))}
                </div>
              </div>

              {/* Description */}
              <div>
                <label className="block text-slate-400 mb-1">Analyst Investigation Notes</label>
                <textarea
                  rows={2}
                  value={formDesc}
                  onChange={(e) => setFormDesc(e.target.value)}
                  placeholder="Context, host impacted, source of indicator..."
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
                />
              </div>

              <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsAddModalOpen(false)}
                  className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 hover:bg-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-cyan-600 text-slate-950 font-bold hover:bg-cyan-500"
                >
                  {editingIOC ? 'Update Indicator' : 'Save to Database'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Import CSV Modal */}
      {isImportModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-lg shadow-2xl p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-mono font-bold text-slate-100 flex items-center space-x-2">
                <FileSpreadsheet className="w-4 h-4 text-cyan-400" />
                <span>Batch CSV Ingestion</span>
              </h3>
              <button onClick={() => setIsImportModalOpen(false)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-slate-400">
              Format: <code className="text-cyan-300">Type,Value,ThreatType,Confidence,Severity</code> (one per line)
            </p>

            <textarea
              rows={6}
              value={csvInput}
              onChange={(e) => setCsvInput(e.target.value)}
              placeholder="IPv4,198.51.100.22,Command and Control,90,High&#10;Domain,phish-test.xyz,Phishing,85,Medium"
              className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-xs font-mono text-slate-200"
            />

            {importNotice && (
              <p className="text-xs font-mono text-cyan-400 bg-cyan-950/40 p-2 rounded border border-cyan-800">
                {importNotice}
              </p>
            )}

            <div className="flex justify-end space-x-2">
              <button
                onClick={() => setIsImportModalOpen(false)}
                className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs font-mono"
              >
                Close
              </button>
              <button
                onClick={handleImportCSVSubmit}
                className="px-3 py-1.5 rounded-lg bg-cyan-600 text-slate-950 font-bold text-xs font-mono hover:bg-cyan-500"
              >
                Execute Ingestion
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
