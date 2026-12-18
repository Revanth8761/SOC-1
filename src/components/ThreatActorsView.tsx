import React, { useState } from 'react';
import {
  Users2,
  Search,
  Globe,
  Crosshair,
  ExternalLink,
  Shield,
  Flag,
  Calendar
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { ThreatActor } from '../types';
import { defangIOC } from '../utils/normalizer';

export const ThreatActorsView: React.FC = () => {
  const { threatActors, iocs, setSelectedIOCId, setActiveTab } = useSOC();
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedActor, setSelectedActor] = useState<ThreatActor | null>(threatActors[0] || null);

  const filteredActors = threatActors.filter(a =>
    a.actor_name.toLowerCase().includes(searchTerm.toLowerCase()) ||
    a.aliases.toLowerCase().includes(searchTerm.toLowerCase()) ||
    a.country.toLowerCase().includes(searchTerm.toLowerCase()) ||
    a.motivation.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const linkedIOCs = selectedActor
    ? iocs.filter(i => i.threat_actor_ids?.includes(selectedActor.actor_id))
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
            <span>Threat Actor Management (APT Profiles)</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 5
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Attribution, nation-state operators, cybercrime syndicates, target sectors, and associated campaign assets.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Actor List */}
        <div className="space-y-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search threat actor, country, alias..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 font-mono focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="space-y-2">
            {filteredActors.map((actor) => {
              const isSelected = selectedActor?.actor_id === actor.actor_id;
              const count = iocs.filter(i => i.threat_actor_ids?.includes(actor.actor_id)).length;

              return (
                <div
                  key={actor.actor_id}
                  onClick={() => setSelectedActor(actor)}
                  className={`p-3.5 rounded-xl border transition-all cursor-pointer ${
                    isSelected
                      ? 'bg-slate-900 border-cyan-500/60 shadow-lg shadow-cyan-950/30'
                      : 'bg-slate-900/60 border-slate-800 hover:border-slate-700 hover:bg-slate-900'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center space-x-2">
                      <Users2 className={`w-4 h-4 ${isSelected ? 'text-cyan-400' : 'text-slate-400'}`} />
                      <span className="font-mono text-xs font-bold text-slate-100">{actor.actor_name}</span>
                    </div>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-950 text-emerald-300 border border-emerald-800">
                      {actor.status}
                    </span>
                  </div>

                  <div className="text-[11px] font-mono text-slate-400 mt-1">
                    Origin: <span className="text-slate-200">{actor.country}</span>
                  </div>

                  <div className="text-[10px] font-mono text-slate-500 truncate mt-0.5">
                    Aliases: {actor.aliases}
                  </div>

                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 mt-2 pt-2 border-t border-slate-800/80">
                    <span>Targeting: {actor.target_sectors.slice(0, 2).join(', ')}</span>
                    <span className="text-cyan-400 font-bold">{count} Linked IOCs</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right Column: Selected Actor Dossier */}
        <div className="lg:col-span-2">
          {selectedActor ? (
            <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-4 gap-2">
                <div>
                  <div className="flex items-center space-x-2">
                    <h2 className="text-base font-mono font-bold text-slate-100">{selectedActor.actor_name}</h2>
                    <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 font-mono">
                      {selectedActor.country}
                    </span>
                  </div>
                  <span className="text-xs text-slate-400 font-mono mt-1 block">
                    Aliases: {selectedActor.aliases}
                  </span>
                </div>

                <div className="flex items-center space-x-2 text-xs font-mono text-slate-400">
                  <Calendar className="w-3.5 h-3.5" />
                  <span>Observed: {selectedActor.first_seen} to {selectedActor.last_seen}</span>
                </div>
              </div>

              {/* Motivation & Sectors */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase">Operational Motivation</span>
                  <p className="text-slate-200 mt-1 font-bold">{selectedActor.motivation}</p>
                </div>

                <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase">Target Industry Sectors</span>
                  <div className="flex flex-wrap gap-1 mt-1.5">
                    {selectedActor.target_sectors.map(sec => (
                      <span key={sec} className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] border border-slate-700">
                        {sec}
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              {/* Description */}
              <div>
                <h3 className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider mb-1">
                  Threat Actor Overview & Modus Operandi
                </h3>
                <p className="text-xs text-slate-300 leading-relaxed bg-slate-950 p-3 rounded-lg border border-slate-800 font-mono">
                  {selectedActor.description}
                </p>
              </div>

              {/* Linked IOCs */}
              <div>
                <h3 className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider mb-2 flex items-center justify-between">
                  <span>Attributed Infrastructure & Indicators</span>
                  <span className="text-[10px] text-cyan-400 font-mono">{linkedIOCs.length} Attributed IOCs</span>
                </h3>

                {linkedIOCs.length === 0 ? (
                  <div className="text-center py-6 text-xs text-slate-500 font-mono bg-slate-950 rounded-lg border border-slate-800">
                    No IOCs currently attributed to this threat group.
                  </div>
                ) : (
                  <div className="bg-slate-950 rounded-lg border border-slate-800 overflow-hidden">
                    <table className="w-full text-left text-xs font-mono">
                      <thead className="bg-slate-900 text-slate-400 text-[11px] uppercase border-b border-slate-800">
                        <tr>
                          <th className="py-2.5 px-3">Type</th>
                          <th className="py-2.5 px-3">Indicator Value</th>
                          <th className="py-2.5 px-3">Threat Classification</th>
                          <th className="py-2.5 px-3">Risk</th>
                          <th className="py-2.5 px-3 text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800">
                        {linkedIOCs.map((ioc) => (
                          <tr key={ioc.ioc_id} className="hover:bg-slate-900/50">
                            <td className="py-2.5 px-3 text-cyan-400">{ioc.ioc_type}</td>
                            <td className="py-2.5 px-3 font-bold text-slate-200 truncate max-w-[200px]" title={ioc.ioc_value}>
                              {ioc.ioc_type === 'Domain' || ioc.ioc_type === 'URL' ? defangIOC(ioc.ioc_value) : ioc.ioc_value}
                            </td>
                            <td className="py-2.5 px-3 text-slate-300">{ioc.threat_type}</td>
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
          ) : (
            <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-8 text-center text-slate-500 font-mono text-xs">
              Select a threat actor profile to inspect details.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
