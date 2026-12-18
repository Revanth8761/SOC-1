import React, { useState } from 'react';
import {
  Network,
  Search,
  ExternalLink,
  Shield,
  HelpCircle,
  Eye,
  Info
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { MitreTechnique } from '../types';
import { defangIOC } from '../utils/normalizer';

export const MitreMatrixView: React.FC = () => {
  const { mitreTechniques, iocs, setSelectedIOCId, setActiveTab } = useSOC();
  const [selectedTech, setSelectedTech] = useState<MitreTechnique | null>(mitreTechniques[0] || null);
  const [filterQuery, setFilterQuery] = useState('');

  // Group by Tactics
  const tactics = [
    'Initial Access',
    'Execution',
    'Credential Access',
    'Command and Control',
    'Exfiltration'
  ];

  const linkedIOCs = selectedTech
    ? iocs.filter(i => i.mitre_ids?.includes(selectedTech.technique_id))
    : [];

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
            <span>MITRE ATT&CK Enterprise Matrix Mapping</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 6
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Tactics, techniques, sub-techniques, and relational mapping to active adversary indicators.
          </p>
        </div>
      </div>

      {/* MITRE Matrix Columns */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
        {tactics.map((tactic) => {
          const techniquesInTactic = mitreTechniques.filter(mt => mt.tactic === tactic);
          return (
            <div key={tactic} className="bg-slate-900/90 border border-slate-800 rounded-xl p-3 flex flex-col space-y-2">
              <div className="border-b border-slate-800 pb-2">
                <span className="text-[10px] font-mono font-bold text-slate-400 uppercase tracking-wider block">
                  Tactic
                </span>
                <h3 className="text-xs font-mono font-bold text-cyan-300 truncate" title={tactic}>
                  {tactic}
                </h3>
              </div>

              <div className="space-y-2 flex-1">
                {techniquesInTactic.map((tech) => {
                  const activeCount = iocs.filter(i => i.mitre_ids?.includes(tech.technique_id)).length;
                  const isSelected = selectedTech?.technique_id === tech.technique_id;

                  return (
                    <div
                      key={tech.technique_id}
                      onClick={() => setSelectedTech(tech)}
                      className={`p-2.5 rounded-lg border text-xs font-mono transition-all cursor-pointer ${
                        isSelected
                          ? 'bg-slate-800 border-cyan-500 shadow-md shadow-cyan-950/40 text-slate-100'
                          : 'bg-slate-950/60 border-slate-800/80 hover:bg-slate-800/60 text-slate-300'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-cyan-400 font-bold">{tech.technique_id}</span>
                        {activeCount > 0 && (
                          <span className="px-1.5 py-0.2 rounded bg-rose-950 text-rose-300 text-[10px] border border-rose-800">
                            {activeCount} IOCs
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] font-medium text-slate-200 mt-1 line-clamp-2">
                        {tech.technique_name}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      {/* Selected Technique Details Drawer */}
      {selectedTech && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-3 gap-2">
            <div>
              <div className="flex items-center space-x-2">
                <span className="text-base font-mono font-bold text-cyan-400">{selectedTech.technique_id}</span>
                <h2 className="text-base font-mono font-bold text-slate-100">{selectedTech.technique_name}</h2>
              </div>
              <span className="text-xs text-slate-400 font-mono mt-0.5 block">
                Tactic Phase: <strong className="text-slate-200">{selectedTech.tactic}</strong>
              </span>
            </div>

            <div className="flex items-center space-x-2">
              <span className="text-xs font-mono px-2.5 py-1 rounded bg-slate-800 text-slate-300 border border-slate-700">
                {linkedIOCs.length} Associated IOCs in Database
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
            {/* Description */}
            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1.5">
              <h3 className="text-[11px] text-slate-400 uppercase font-bold flex items-center space-x-1.5">
                <Info className="w-3.5 h-3.5 text-cyan-400" />
                <span>Technique Description</span>
              </h3>
              <p className="text-slate-300 leading-relaxed">
                {selectedTech.description}
              </p>
            </div>

            {/* Detection Guidance */}
            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1.5">
              <h3 className="text-[11px] text-slate-400 uppercase font-bold flex items-center space-x-1.5">
                <Shield className="w-3.5 h-3.5 text-emerald-400" />
                <span>Detection & Telemetry Guidance</span>
              </h3>
              <p className="text-slate-300 leading-relaxed">
                {selectedTech.detection_guidance}
              </p>
            </div>
          </div>

          {/* Linked IOCs for this MITRE Technique */}
          <div>
            <h3 className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider mb-2">
              Correlated Active Indicators ({linkedIOCs.length})
            </h3>
            {linkedIOCs.length === 0 ? (
              <div className="text-center py-6 text-xs text-slate-500 font-mono bg-slate-950 rounded-lg border border-slate-800">
                No active IOCs in database currently associated with this technique.
              </div>
            ) : (
              <div className="bg-slate-950 rounded-lg border border-slate-800 overflow-hidden font-mono text-xs">
                <table className="w-full text-left">
                  <thead className="bg-slate-900 text-slate-400 text-[11px] uppercase border-b border-slate-800">
                    <tr>
                      <th className="py-2.5 px-3">Type</th>
                      <th className="py-2.5 px-3">Indicator Value</th>
                      <th className="py-2.5 px-3">Threat Type</th>
                      <th className="py-2.5 px-3">Confidence</th>
                      <th className="py-2.5 px-3">Risk</th>
                      <th className="py-2.5 px-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {linkedIOCs.map((ioc) => (
                      <tr key={ioc.ioc_id} className="hover:bg-slate-900/50">
                        <td className="py-2.5 px-3 text-cyan-400">{ioc.ioc_type}</td>
                        <td className="py-2.5 px-3 font-bold text-slate-200 truncate max-w-[240px]" title={ioc.ioc_value}>
                          {ioc.ioc_type === 'Domain' || ioc.ioc_type === 'URL' ? defangIOC(ioc.ioc_value) : ioc.ioc_value}
                        </td>
                        <td className="py-2.5 px-3 text-slate-300">{ioc.threat_type}</td>
                        <td className="py-2.5 px-3 text-slate-400">{ioc.confidence}%</td>
                        <td className="py-2.5 px-3 font-bold text-rose-400">{ioc.risk_score}/100</td>
                        <td className="py-2.5 px-3 text-right">
                          <button
                            onClick={() => handleInvestigateIOC(ioc.ioc_id)}
                            className="px-2 py-0.5 bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 rounded text-[11px]"
                          >
                            Investigate
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
