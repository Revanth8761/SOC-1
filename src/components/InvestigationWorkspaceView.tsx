import React, { useState } from 'react';
import {
  Microscope,
  Search,
  Copy,
  Check,
  ShieldAlert,
  Bug,
  Users2,
  Network,
  BellRing,
  ExternalLink,
  FolderPlus,
  FileDown,
  Info,
  Calendar,
  Layers
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { defangIOC } from '../utils/normalizer';

export const InvestigationWorkspaceView: React.FC = () => {
  const {
    iocs,
    selectedIOCId,
    setSelectedIOCId,
    malware,
    threatActors,
    mitreTechniques,
    alerts,
    incidents,
    escalateAlertToIncident,
    setActiveTab,
    logAuditAction
  } = useSOC();

  const [copied, setCopied] = useState(false);
  const [iocSearch, setIocSearch] = useState('');

  const currentIOC = iocs.find(i => i.ioc_id === selectedIOCId) || iocs[0];

  const linkedMalware = currentIOC
    ? malware.filter(m => currentIOC.malware_ids?.includes(m.malware_id))
    : [];

  const linkedActors = currentIOC
    ? threatActors.filter(a => currentIOC.threat_actor_ids?.includes(a.actor_id))
    : [];

  const linkedMitre = currentIOC
    ? mitreTechniques.filter(mt => currentIOC.mitre_ids?.includes(mt.technique_id))
    : [];

  const linkedAlerts = currentIOC
    ? alerts.filter(a => a.ioc_id === currentIOC.ioc_id)
    : [];

  const handleCopyDefanged = () => {
    if (!currentIOC) return;
    navigator.clipboard.writeText(defangIOC(currentIOC.ioc_value));
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleExportDossier = () => {
    if (!currentIOC) return;
    const dossier = {
      ioc_id: currentIOC.ioc_id,
      indicator: currentIOC.ioc_value,
      defanged: defangIOC(currentIOC.ioc_value),
      type: currentIOC.ioc_type,
      threat_type: currentIOC.threat_type,
      risk_score: currentIOC.risk_score,
      confidence: currentIOC.confidence,
      severity: currentIOC.severity,
      malware: linkedMalware.map(m => m.malware_name),
      threat_actors: linkedActors.map(a => a.actor_name),
      mitre_techniques: linkedMitre.map(mt => `${mt.technique_id} - ${mt.technique_name}`),
      correlated_alerts: linkedAlerts.length,
      exported_at: new Date().toISOString()
    };

    const blob = new Blob([JSON.stringify(dossier, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `ioc_dossier_${currentIOC.ioc_id}_${currentIOC.ioc_type}.json`;
    link.click();
    logAuditAction('DOSSIER_EXPORT', 'IOC', String(currentIOC.ioc_id), 'Exported threat dossier JSON');
  };

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>Unified IOC Investigation Workspace & Dossier</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 11
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Pivot cross-correlation: Connects indicators to malware signatures, threat actors, MITRE tactics, and security incidents.
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={handleExportDossier}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono flex items-center space-x-1.5 transition-colors border border-slate-700"
          >
            <FileDown className="w-3.5 h-3.5" />
            <span>Export Dossier (JSON)</span>
          </button>
        </div>
      </div>

      {/* Target IOC Selector & Bar */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 font-mono text-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center space-x-2 flex-1">
            <label className="text-slate-400 whitespace-nowrap">Target Indicator:</label>
            <select
              value={selectedIOCId || currentIOC?.ioc_id}
              onChange={(e) => setSelectedIOCId(Number(e.target.value))}
              className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-cyan-300 font-bold focus:outline-none focus:border-cyan-500 w-full max-w-md"
            >
              {iocs.map(ioc => (
                <option key={ioc.ioc_id} value={ioc.ioc_id}>
                  [{ioc.ioc_type}] {defangIOC(ioc.ioc_value)} (Risk: {ioc.risk_score} - {ioc.threat_type})
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={handleCopyDefanged}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono flex items-center space-x-1.5 transition-colors border border-slate-700"
              title="Copy defanged version safely"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied Defanged!' : 'Copy Defanged'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Core Dossier Grid */}
      {currentIOC ? (
        <div className="space-y-6 font-mono text-xs">
          {/* Top Hero Dossier Card */}
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-6">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-5">
              <div>
                <div className="flex items-center space-x-2.5">
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-bold">
                    {currentIOC.ioc_type}
                  </span>
                  <h2 className="text-lg font-bold text-cyan-300 select-all">
                    {defangIOC(currentIOC.ioc_value)}
                  </h2>
                  <span className={`text-xs px-2 py-0.5 rounded font-bold ${
                    currentIOC.status === 'Active' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                    currentIOC.status === 'Investigating' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                    'bg-slate-800 text-slate-400'
                  }`}>
                    {currentIOC.status}
                  </span>
                </div>

                <p className="text-slate-300 text-xs mt-2 max-w-2xl">
                  {currentIOC.description || 'No analyst description recorded for this indicator.'}
                </p>

                <div className="flex flex-wrap items-center gap-4 text-[11px] text-slate-400 mt-3">
                  <span>Source: <strong className="text-slate-200">{currentIOC.source}</strong></span>
                  <span>First Seen: <strong className="text-slate-200">{currentIOC.first_seen}</strong></span>
                  <span>Last Seen: <strong className="text-slate-200">{currentIOC.last_seen}</strong></span>
                </div>
              </div>

              {/* Risk & Confidence Meter */}
              <div className="flex items-center space-x-4 bg-slate-950 p-4 rounded-xl border border-slate-800">
                <div className="text-center">
                  <span className="text-[10px] text-slate-500 uppercase block">Risk Score</span>
                  <div className={`text-3xl font-bold mt-0.5 ${
                    currentIOC.risk_score >= 76 ? 'text-rose-400' :
                    currentIOC.risk_score >= 51 ? 'text-amber-400' :
                    'text-emerald-400'
                  }`}>
                    {currentIOC.risk_score}
                  </div>
                  <span className="text-[10px] text-slate-500">/ 100</span>
                </div>

                <div className="h-10 w-px bg-slate-800" />

                <div className="text-center">
                  <span className="text-[10px] text-slate-500 uppercase block">Confidence</span>
                  <div className="text-3xl font-bold text-cyan-400 mt-0.5">
                    {currentIOC.confidence}%
                  </div>
                  <span className="text-[10px] text-slate-500">Telemetry</span>
                </div>
              </div>
            </div>

            {/* Relational Cross-Pivots */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-5">
              {/* Linked Malware */}
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400 font-bold uppercase text-[11px] flex items-center space-x-1.5">
                    <Bug className="w-3.5 h-3.5 text-purple-400" />
                    <span>Malware Signatures</span>
                  </span>
                  <span className="text-[10px] text-slate-500">{linkedMalware.length} Linked</span>
                </div>

                {linkedMalware.length === 0 ? (
                  <div className="text-slate-500 text-[11px] py-2">No malware family linked.</div>
                ) : (
                  <div className="space-y-1.5">
                    {linkedMalware.map(m => (
                      <div key={m.malware_id} className="p-2 rounded bg-slate-900 border border-slate-800">
                        <div className="font-bold text-purple-300">{m.malware_name}</div>
                        <div className="text-[10px] text-slate-400 mt-0.5">{m.family} • {m.severity}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Linked Threat Actors */}
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400 font-bold uppercase text-[11px] flex items-center space-x-1.5">
                    <Users2 className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Attributed Threat Actors</span>
                  </span>
                  <span className="text-[10px] text-slate-500">{linkedActors.length} Groups</span>
                </div>

                {linkedActors.length === 0 ? (
                  <div className="text-slate-500 text-[11px] py-2">No threat group attributed.</div>
                ) : (
                  <div className="space-y-1.5">
                    {linkedActors.map(a => (
                      <div key={a.actor_id} className="p-2 rounded bg-slate-900 border border-slate-800">
                        <div className="font-bold text-cyan-300">{a.actor_name} ({a.country})</div>
                        <div className="text-[10px] text-slate-400 mt-0.5">Aliases: {a.aliases}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Linked MITRE Techniques */}
              <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400 font-bold uppercase text-[11px] flex items-center space-x-1.5">
                    <Network className="w-3.5 h-3.5 text-amber-400" />
                    <span>MITRE ATT&CK Matrix</span>
                  </span>
                  <span className="text-[10px] text-slate-500">{linkedMitre.length} Techniques</span>
                </div>

                {linkedMitre.length === 0 ? (
                  <div className="text-slate-500 text-[11px] py-2">No MITRE techniques linked.</div>
                ) : (
                  <div className="space-y-1.5">
                    {linkedMitre.map(mt => (
                      <div key={mt.technique_id} className="p-2 rounded bg-slate-900 border border-slate-800">
                        <div className="font-bold text-amber-300">{mt.technique_id}: {mt.technique_name}</div>
                        <div className="text-[10px] text-slate-400 mt-0.5">{mt.tactic}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Pivot Table: Correlated Alerts for this IOC */}
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <h3 className="font-bold text-slate-200 uppercase tracking-wider text-xs flex items-center space-x-2">
                <BellRing className="w-3.5 h-3.5 text-rose-400" />
                <span>Pivot Alert Feed Matching Indicator ({linkedAlerts.length} Events)</span>
              </h3>
            </div>

            {linkedAlerts.length === 0 ? (
              <div className="p-8 text-center text-slate-500">
                No active security alerts matching this indicator.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-3">Alert ID</th>
                    <th className="py-2.5 px-3">Source</th>
                    <th className="py-2.5 px-3">Type</th>
                    <th className="py-2.5 px-3">Endpoint (Src → Dst)</th>
                    <th className="py-2.5 px-3">Hostname</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-3">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {linkedAlerts.map(alert => (
                    <tr key={alert.alert_id} className="hover:bg-slate-800/50">
                      <td className="py-2.5 px-3 text-slate-500">#{alert.alert_id}</td>
                      <td className="py-2.5 px-3 text-cyan-400">{alert.source}</td>
                      <td className="py-2.5 px-3 font-bold text-slate-200">{alert.alert_type}</td>
                      <td className="py-2.5 px-3 text-slate-300">
                        {alert.source_ip} → {alert.destination_ip}
                      </td>
                      <td className="py-2.5 px-3 text-slate-400">{alert.hostname || '—'}</td>
                      <td className="py-2.5 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          alert.severity === 'Critical' ? 'bg-rose-950 text-rose-300' : 'bg-slate-800 text-slate-300'
                        }`}>
                          {alert.severity}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{alert.status}</td>
                      <td className="py-2.5 px-3 text-slate-400">{alert.timestamp}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      ) : (
        <div className="p-8 text-center text-slate-500 font-mono text-xs">
          Select an indicator of compromise to begin investigation.
        </div>
      )}
    </div>
  );
};
