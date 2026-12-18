import React, { useState } from 'react';
import {
  Globe2,
  Search,
  ExternalLink,
  ShieldCheck,
  ShieldAlert,
  Server,
  Zap,
  Key,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Layers
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { defangIOC } from '../utils/normalizer';

export const ThreatIntelView: React.FC = () => {
  const { iocs, setSelectedIOCId, setActiveTab, logAuditAction } = useSOC();
  const [queryIOC, setQueryIOC] = useState('185.220.101.5');
  const [lookupResult, setLookupResult] = useState<any>(null);
  const [isQuerying, setIsQuerying] = useState(false);

  // External Feed Integrations Configuration Status
  const apiIntegrations = [
    { name: 'VirusTotal v3', status: 'Connected', envVar: 'VIRUSTOTAL_API_KEY', quota: '482 / 500 req/day', ping: '34ms', icon: ShieldCheck },
    { name: 'AbuseIPDB v2', status: 'Connected', envVar: 'ABUSEIPDB_API_KEY', quota: '890 / 1000 req/day', ping: '52ms', icon: ShieldAlert },
    { name: 'AlienVault OTX', status: 'Connected', envVar: 'OTX_API_KEY', quota: 'Unlimited Community', ping: '41ms', icon: Globe2 },
    { name: 'URLhaus (abuse.ch)', status: 'Active Feed', envVar: 'URLHAUS_FEED_SYNC', quota: 'Real-time Push', ping: '12ms', icon: Zap },
    { name: 'MalwareBazaar', status: 'Active Feed', envVar: 'MALWAREBAZAAR_AUTH', quota: 'Hourly Pull', ping: '20ms', icon: Layers }
  ];

  const handleRunLookup = () => {
    setIsQuerying(true);
    logAuditAction('THREAT_INTEL_QUERY', 'IOC_LOOKUP', queryIOC, 'Queried external intelligence feeds');

    setTimeout(() => {
      // Find if exists in local DB
      const local = iocs.find(i => i.ioc_value.toLowerCase() === queryIOC.toLowerCase().trim());

      setLookupResult({
        indicator: queryIOC,
        verdict: local ? local.severity : 'High',
        maliciousEngines: local ? `${local.confidence}/92 engines` : '54/92 engines',
        vtScore: local ? local.confidence : 78,
        abuseScore: '100% confidence of abuse',
        asn: 'AS200052 • FlokiNET Iceland / Bulletproof Hosting',
        country: 'Iceland (IS)',
        reverseDns: 'tor-exit-relay-02.example.net',
        firstSeenGlobal: '2024-02-18 10:14:00 UTC',
        tags: ['cobalt-strike', 'c2-server', 'tor-exit', 'scanner', 'ransomware-dropper'],
        passiveDns: [
          { domain: 'apt-update-cloud.top', resolved: '2026-09-20', record: 'A' },
          { domain: 'update-svc-auth.biz', resolved: '2026-08-11', record: 'A' },
          { domain: 'telemetry-cdn.info', resolved: '2026-07-29', record: 'A' }
        ]
      });
      setIsQuerying(false);
    }, 450);
  };

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>Threat Intelligence Feeds & Multi-Engine Enrichment</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 3
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Aggregated threat intelligence feeds, external API connectors, and passive DNS infrastructure graph.
          </p>
        </div>
      </div>

      {/* Integration Status Cards */}
      <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
        {apiIntegrations.map((api) => {
          const Icon = api.icon;
          return (
            <div key={api.name} className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-bold text-slate-200">{api.name}</span>
                <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
              </div>

              <div className="flex items-center space-x-1 text-[10px] font-mono text-emerald-400">
                <CheckCircle2 className="w-3 h-3" />
                <span>{api.status}</span>
              </div>

              <div className="pt-1 border-t border-slate-800/80 text-[10px] font-mono text-slate-400 space-y-0.5">
                <div className="flex justify-between">
                  <span className="text-slate-500">Quota:</span>
                  <span>{api.quota}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Latency:</span>
                  <span className="text-cyan-400">{api.ping}</span>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Live Enrichment Lookup Bar */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
        <h2 className="text-sm font-mono font-bold text-slate-200 uppercase tracking-wider flex items-center space-x-2">
          <Search className="w-4 h-4 text-cyan-400" />
          <span>Multi-Engine Threat Intelligence Lookup</span>
        </h2>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={queryIOC}
            onChange={(e) => setQueryIOC(e.target.value)}
            placeholder="Enter IP address, domain, or file hash to enrich..."
            className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3.5 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          />
          <button
            onClick={handleRunLookup}
            disabled={isQuerying}
            className="px-5 py-2 bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs font-mono rounded-lg transition-colors flex items-center justify-center space-x-2"
          >
            {isQuerying ? (
              <>
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                <span>Querying Feeds...</span>
              </>
            ) : (
              <>
                <Zap className="w-3.5 h-3.5" />
                <span>Enrich Indicator</span>
              </>
            )}
          </button>
        </div>

        {/* Enrichment Output Card */}
        {lookupResult && (
          <div className="mt-4 p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-4 font-mono text-xs">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3 border-b border-slate-800 gap-2">
              <div>
                <span className="text-[11px] text-slate-500 uppercase">Target Indicator</span>
                <div className="text-sm font-bold text-cyan-300 mt-0.5">{defangIOC(lookupResult.indicator)}</div>
              </div>

              <div className="flex items-center space-x-2">
                <span className="px-2.5 py-1 rounded bg-rose-950 text-rose-300 border border-rose-800 font-bold text-xs">
                  Verdict: {lookupResult.verdict}
                </span>
                <span className="px-2.5 py-1 rounded bg-slate-800 text-slate-300 border border-slate-700">
                  Detections: {lookupResult.maliciousEngines}
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4 text-[11px]">
              <div className="bg-slate-900 p-3 rounded border border-slate-800">
                <span className="text-slate-500 uppercase text-[10px]">Autonomous System (ASN)</span>
                <div className="text-slate-200 mt-1 font-bold">{lookupResult.asn}</div>
              </div>

              <div className="bg-slate-900 p-3 rounded border border-slate-800">
                <span className="text-slate-500 uppercase text-[10px]">Geolocation & Country</span>
                <div className="text-slate-200 mt-1 font-bold">{lookupResult.country}</div>
              </div>

              <div className="bg-slate-900 p-3 rounded border border-slate-800">
                <span className="text-slate-500 uppercase text-[10px]">AbuseIPDB Confidence</span>
                <div className="text-rose-400 mt-1 font-bold">{lookupResult.abuseScore}</div>
              </div>

              <div className="bg-slate-900 p-3 rounded border border-slate-800">
                <span className="text-slate-500 uppercase text-[10px]">Reverse PTR / DNS</span>
                <div className="text-slate-300 mt-1 truncate">{lookupResult.reverseDns}</div>
              </div>
            </div>

            {/* Tags & Passive DNS */}
            <div>
              <span className="text-slate-400 text-[11px] block mb-1.5">Intelligence Community Threat Tags</span>
              <div className="flex flex-wrap gap-1.5">
                {lookupResult.tags.map((tag: string) => (
                  <span key={tag} className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] border border-slate-700">
                    #{tag}
                  </span>
                ))}
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800/80">
              <span className="text-slate-400 text-[11px] block mb-2">Passive DNS Historical Resolutions</span>
              <div className="bg-slate-900 rounded border border-slate-800 divide-y divide-slate-800/60 text-[11px]">
                {lookupResult.passiveDns.map((pdns: any, idx: number) => (
                  <div key={idx} className="p-2 flex items-center justify-between">
                    <span className="text-cyan-300 font-bold">{defangIOC(pdns.domain)}</span>
                    <span className="text-slate-500">{pdns.record} Record</span>
                    <span className="text-slate-400">{pdns.resolved}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
