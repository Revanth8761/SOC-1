import React, { useMemo, useState } from 'react';
import {
  Shield,
  AlertTriangle,
  Globe,
  FileCode,
  Link,
  Flame,
  FolderGit2,
  ArrowUpRight,
  TrendingUp,
  RefreshCw,
  Search,
  ExternalLink,
  Clock,
  Terminal,
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { defangIOC } from '../utils/normalizer';
import {
  buildUnifiedSplunkEvents,
  executeSPLQuery,
  TimeRangeKey,
} from '../utils/splEngine';

const TIME_RANGES: { key: TimeRangeKey; label: string }[] = [
  { key: '15m', label: 'Last 15 minutes' },
  { key: '4h', label: 'Last 4 hours' },
  { key: '24h', label: 'Last 24 hours' },
  { key: '7d', label: 'Last 7 days' },
  { key: 'all', label: 'All time' },
];

export const DashboardView: React.FC = () => {
  const {
    iocs,
    alerts,
    incidents,
    malware,
    mitreTechniques,
    auditLogs,
    timeline,
    setSelectedIOCId,
    setActiveTab,
    setSplQuery,
    logAuditAction,
  } = useSOC();

  const [timeRange, setTimeRange] = useState<TimeRangeKey>('all');
  const [quickSplInput, setQuickSplInput] = useState<string>('');
  const [refreshTick, setRefreshTick] = useState<number>(0);

  // Build unified Splunk event stream for time-range filtering & histogram
  const allSplunkEvents = useMemo(
    () => buildUnifiedSplunkEvents(alerts, iocs, incidents, auditLogs, timeline),
    [alerts, iocs, incidents, auditLogs, timeline, refreshTick]
  );

  const splResult = useMemo(
    () => executeSPLQuery('index=*', allSplunkEvents, timeRange),
    [allSplunkEvents, timeRange]
  );

  // Derive scoped IOCs, alerts, incidents based on selected timeRange
  const scopedIOCIds = useMemo(
    () => new Set(splResult.events.filter((e) => e.ioc_id).map((e) => e.ioc_id)),
    [splResult.events]
  );
  const scopedAlertIds = useMemo(
    () => new Set(splResult.events.filter((e) => e.alert_id).map((e) => e.alert_id)),
    [splResult.events]
  );
  const scopedIncidentIds = useMemo(
    () => new Set(splResult.events.filter((e) => e.incident_id).map((e) => e.incident_id)),
    [splResult.events]
  );

  const filteredIOCs = useMemo(
    () => (timeRange === 'all' ? iocs : iocs.filter((i) => scopedIOCIds.has(i.ioc_id))),
    [iocs, timeRange, scopedIOCIds]
  );
  const filteredAlerts = useMemo(
    () => (timeRange === 'all' ? alerts : alerts.filter((a) => scopedAlertIds.has(a.alert_id))),
    [alerts, timeRange, scopedAlertIds]
  );
  const filteredIncidents = useMemo(
    () =>
      timeRange === 'all'
        ? incidents
        : incidents.filter((inc) => scopedIncidentIds.has(inc.incident_id)),
    [incidents, timeRange, scopedIncidentIds]
  );

  // KPI Calculations
  const totalIOCs = filteredIOCs.length;
  const maliciousIPs = filteredIOCs.filter(
    (i) => i.ioc_type === 'IPv4' || i.ioc_type === 'IPv6'
  ).length;
  const maliciousDomains = filteredIOCs.filter((i) => i.ioc_type === 'Domain').length;
  const maliciousHashes = filteredIOCs.filter(
    (i) => i.ioc_type === 'MD5' || i.ioc_type === 'SHA1' || i.ioc_type === 'SHA256'
  ).length;
  const maliciousURLs = filteredIOCs.filter((i) => i.ioc_type === 'URL').length;
  const activeThreats = filteredIOCs.filter((i) => i.status === 'Active').length;
  const criticalAlerts = filteredAlerts.filter((a) => a.severity === 'Critical').length;
  const openIncidents = filteredIncidents.filter((inc) => inc.status !== 'Closed').length;

  // Chart 1: IOC Type Distribution
  const typeCounts = filteredIOCs.reduce((acc, curr) => {
    acc[curr.ioc_type] = (acc[curr.ioc_type] || 0) + 1;
    return acc;
  }, {} as Record<string, number>);

  // Chart 2: Threat Severity Distribution
  const severityCounts = {
    Critical: filteredIOCs.filter((i) => i.severity === 'Critical').length,
    High: filteredIOCs.filter((i) => i.severity === 'High').length,
    Medium: filteredIOCs.filter((i) => i.severity === 'Medium').length,
    Low: filteredIOCs.filter((i) => i.severity === 'Low').length,
  };

  // Chart 4 & 5: Top Malicious IPs & Domains by Risk Score
  const topIPs = filteredIOCs
    .filter((i) => i.ioc_type === 'IPv4' || i.ioc_type === 'IPv6')
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, 4);

  const topDomains = filteredIOCs
    .filter((i) => i.ioc_type === 'Domain')
    .sort((a, b) => b.risk_score - a.risk_score)
    .slice(0, 4);

  // Chart 7: MITRE Distribution
  const mitreDist = mitreTechniques
    .map((mt) => ({
      id: mt.technique_id,
      name: mt.technique_name,
      count: filteredIOCs.filter((i) => i.mitre_ids?.includes(mt.technique_id)).length,
    }))
    .filter((m) => m.count > 0);

  const maxBucketTotal = Math.max(1, ...splResult.timelineBuckets.map((b) => b.total));

  const handleInvestigate = (iocId: number) => {
    setSelectedIOCId(iocId);
    setActiveTab('investigation');
  };

  const handleDrilldownToSPL = (query: string) => {
    setSplQuery(query);
    setActiveTab('splunk_search');
  };

  const handleQuickSPLSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const targetQuery = quickSplInput.trim() || 'index=* | sort -timestamp';
    handleDrilldownToSPL(targetQuery);
  };

  const handleRefresh = () => {
    setRefreshTick((t) => t + 1);
    logAuditAction('DASHBOARD_REFRESH', 'METRICS', 'ALL', 'Refreshed Security Posture telemetry');
  };

  return (
    <div className="p-6 space-y-5 max-w-[1700px] mx-auto">
      {/* Header & Splunk ES Global Time Range + Quick Search Bar */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            Security Posture Dashboard
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Enterprise security posture, active IOC correlation telemetry, and notable event drilldowns.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Quick SPL Search Bar */}
          <form onSubmit={handleQuickSPLSubmit} className="flex items-center gap-1.5">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-emerald-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={quickSplInput}
                onChange={(e) => setQuickSplInput(e.target.value)}
                placeholder="Search SPL (e.g. index=zeek severity=Critical)..."
                className="w-64 sm:w-72 bg-slate-900 border border-slate-700 focus:border-emerald-500 rounded-lg pl-8 pr-3 py-1.5 text-xs font-mono text-emerald-300 placeholder-slate-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-semibold text-xs flex items-center space-x-1 transition-colors whitespace-nowrap shrink-0"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>Search SPL</span>
            </button>
          </form>

          {/* Global Time Range Picker */}
          <div className="relative flex items-center">
            <Clock className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 pointer-events-none" />
            <select
              value={timeRange}
              onChange={(e) => setTimeRange(e.target.value as TimeRangeKey)}
              className="bg-slate-900 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg pl-8 pr-7 py-1.5 focus:outline-none focus:border-cyan-500 cursor-pointer"
              aria-label="Global Dashboard Time Range"
            >
              {TIME_RANGES.map((r) => (
                <option key={r.key} value={r.key}>
                  {r.label}
                </option>
              ))}
            </select>
          </div>

          <button
            onClick={handleRefresh}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 text-xs font-medium flex items-center space-x-1.5 transition-colors border border-slate-700 whitespace-nowrap shrink-0"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Top KPI Cards Grid (Clickable Drilldowns) */}
      <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-3">
        <button
          type="button"
          onClick={() => handleDrilldownToSPL('index=threat_intel | sort -risk_score')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 relative overflow-hidden transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-medium text-slate-400">Total IOCs</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-1">{totalIOCs}</div>
          <div className="text-[11px] text-cyan-400 font-mono mt-1">DB Indexed</div>
          <Shield className="w-7 h-7 text-cyan-500/15 absolute right-2.5 bottom-2.5" />
        </button>

        <button
          type="button"
          onClick={() => handleDrilldownToSPL('index=threat_intel ioc_type=IPv4 | sort -risk_score')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 relative overflow-hidden transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-medium text-slate-400">Malicious IPs</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-rose-400 mt-1">{maliciousIPs}</div>
          <div className="text-[11px] text-slate-500 font-mono mt-1">IPv4 &amp; IPv6</div>
          <Flame className="w-7 h-7 text-rose-500/15 absolute right-2.5 bottom-2.5" />
        </button>

        <button
          type="button"
          onClick={() => handleDrilldownToSPL('index=threat_intel ioc_type=Domain | sort -risk_score')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 relative overflow-hidden transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-medium text-slate-400">Malicious Domains</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-amber-400 mt-1">{maliciousDomains}</div>
          <div className="text-[11px] text-slate-500 font-mono mt-1">FQDNs Filtered</div>
          <Globe className="w-7 h-7 text-amber-500/15 absolute right-2.5 bottom-2.5" />
        </button>

        <button
          type="button"
          onClick={() => handleDrilldownToSPL('index=threat_intel ioc_type=SHA256 OR ioc_type=MD5')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 relative overflow-hidden transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-medium text-slate-400">Malicious Hashes</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-purple-400 mt-1">{maliciousHashes}</div>
          <div className="text-[11px] text-slate-500 font-mono mt-1">SHA256 / MD5</div>
          <FileCode className="w-7 h-7 text-purple-500/15 absolute right-2.5 bottom-2.5" />
        </button>

        <button
          type="button"
          onClick={() => handleDrilldownToSPL('index=threat_intel ioc_type=URL')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 relative overflow-hidden transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-medium text-slate-400">URLs Tracked</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-sky-400 mt-1">{maliciousURLs}</div>
          <div className="text-[11px] text-slate-500 font-mono mt-1">Phish &amp; Droppers</div>
          <Link className="w-7 h-7 text-sky-500/15 absolute right-2.5 bottom-2.5" />
        </button>

        <button
          type="button"
          onClick={() => handleDrilldownToSPL('index=threat_intel status=Active | sort -risk_score')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 relative overflow-hidden transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-medium text-slate-400">Active Threats</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400 mt-1">{activeThreats}</div>
          <div className="text-[11px] text-emerald-500/80 font-mono mt-1">Unmitigated</div>
          <TrendingUp className="w-7 h-7 text-emerald-500/15 absolute right-2.5 bottom-2.5" />
        </button>

        <button
          type="button"
          onClick={() => handleDrilldownToSPL('severity=Critical | sort -timestamp')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 relative overflow-hidden transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-medium text-slate-400">Critical Alerts</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-rose-500 mt-1">{criticalAlerts}</div>
          <div className="text-[11px] text-rose-500/80 font-mono mt-1">Require Triage</div>
          <AlertTriangle className="w-7 h-7 text-rose-500/15 absolute right-2.5 bottom-2.5" />
        </button>

        <button
          type="button"
          onClick={() => handleDrilldownToSPL('index=notable | sort -timestamp')}
          className="text-left bg-slate-900 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 relative overflow-hidden transition-colors cursor-pointer"
        >
          <div className="text-[11px] font-medium text-slate-400">Open Incidents</div>
          <div className="text-2xl font-bold font-mono tabular-nums text-amber-400 mt-1">{openIncidents}</div>
          <div className="text-[11px] text-amber-500/80 font-mono mt-1">In Investigation</div>
          <FolderGit2 className="w-7 h-7 text-amber-500/15 absolute right-2.5 bottom-2.5" />
        </button>
      </div>

      {/* Row of Visual Analytics Panels */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* Panel 1: IOC Type Breakdown */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3">
            <h3 className="text-xs font-semibold text-slate-200">
              IOC Type Distribution
            </h3>
            <button
              type="button"
              onClick={() => handleDrilldownToSPL('index=threat_intel | stats count by ioc_type')}
              className="text-[11px] font-mono text-emerald-400 hover:underline flex items-center space-x-1"
            >
              <span>SPL</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-2.5">
            {Object.keys(typeCounts).length === 0 ? (
              <p className="text-xs text-slate-500 py-6 text-center">No indicators in selected window</p>
            ) : (
              Object.entries(typeCounts).map(([type, count]) => {
                const pct = Math.round((count / Math.max(1, totalIOCs)) * 100);
                return (
                  <button
                    key={type}
                    type="button"
                    onClick={() => handleDrilldownToSPL(`index=threat_intel ioc_type=${type}`)}
                    className="w-full text-left group"
                  >
                    <div className="flex justify-between text-xs font-mono text-slate-300 group-hover:text-cyan-300 mb-1">
                      <span>{type}</span>
                      <span className="text-slate-400 tabular-nums">{count} ({pct}%)</span>
                    </div>
                    <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className="h-full bg-cyan-500 rounded-full"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Panel 2: Threat Severity Distribution */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3">
            <h3 className="text-xs font-semibold text-slate-200">
              Threat Severity Tier
            </h3>
            <button
              type="button"
              onClick={() => handleDrilldownToSPL('index=* | stats count by severity')}
              className="text-[11px] font-mono text-emerald-400 hover:underline flex items-center space-x-1"
            >
              <span>SPL</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-2.5">
            {[
              { label: 'Critical', count: severityCounts.Critical, color: 'bg-rose-500' },
              { label: 'High', count: severityCounts.High, color: 'bg-amber-500' },
              { label: 'Medium', count: severityCounts.Medium, color: 'bg-sky-500' },
              { label: 'Low', count: severityCounts.Low, color: 'bg-emerald-500' },
            ].map((sev) => {
              const pct = totalIOCs > 0 ? Math.round((sev.count / totalIOCs) * 100) : 0;
              return (
                <button
                  key={sev.label}
                  type="button"
                  onClick={() => handleDrilldownToSPL(`severity=${sev.label} | sort -timestamp`)}
                  className="w-full text-left group"
                >
                  <div className="flex justify-between text-xs font-mono text-slate-300 group-hover:text-cyan-300 mb-1">
                    <span>{sev.label}</span>
                    <span className="text-slate-400 tabular-nums">{sev.count} ({pct}%)</span>
                  </div>
                  <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
                    <div
                      className={`h-full ${sev.color} rounded-full`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Panel 3: Live Splunk Event Volume Histogram */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3">
            <h3 className="text-xs font-semibold text-slate-200">
              Event Timeline Velocity
            </h3>
            <button
              type="button"
              onClick={() => handleDrilldownToSPL('index=* | sort -timestamp')}
              className="text-[11px] font-mono text-emerald-400 hover:underline flex items-center space-x-1"
            >
              <span>Inspect ({splResult.events.length})</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="h-32 flex items-end justify-between gap-1 pt-4">
            {splResult.timelineBuckets.map((bucket, idx) => {
              const heightPct =
                bucket.total > 0 ? Math.max(10, Math.round((bucket.total / maxBucketTotal) * 100)) : 4;
              return (
                <div
                  key={idx}
                  className="flex-1 flex flex-col items-center justify-end h-full group"
                  title={`${bucket.fullRange}: ${bucket.total} event(s)`}
                >
                  <div className="text-[10px] font-mono tabular-nums text-slate-400 opacity-0 group-hover:opacity-100 transition-opacity mb-0.5">
                    {bucket.total}
                  </div>
                  <div
                    className={`w-full rounded-t-xs transition-colors ${
                      bucket.critical > 0
                        ? 'bg-rose-500/80 group-hover:bg-rose-400'
                        : bucket.high > 0
                        ? 'bg-amber-500/80 group-hover:bg-amber-400'
                        : bucket.total > 0
                        ? 'bg-emerald-500/80 group-hover:bg-emerald-400'
                        : 'bg-slate-800'
                    }`}
                    style={{ height: `${heightPct}%` }}
                  />
                </div>
              );
            })}
          </div>
          <div className="flex justify-between text-[10px] font-mono tabular-nums text-slate-500 mt-1.5">
            <span>{splResult.timelineBuckets[0]?.label || '—'}</span>
            <span>{splResult.timelineBuckets[splResult.timelineBuckets.length - 1]?.label || '—'}</span>
          </div>
        </div>

        {/* Panel 4: MITRE ATT&CK Top Techniques */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3">
            <h3 className="text-xs font-semibold text-slate-200">
              MITRE Technique Coverage
            </h3>
            <button
              onClick={() => setActiveTab('mitre')}
              className="text-[11px] font-mono text-cyan-400 hover:underline flex items-center space-x-1"
            >
              <span>Matrix</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="space-y-2">
            {mitreDist.slice(0, 4).map((m) => (
              <div
                key={m.id}
                className="text-xs font-mono bg-slate-950/60 px-2.5 py-2 rounded-lg border border-slate-800/80 flex items-center justify-between"
              >
                <div className="truncate mr-2">
                  <span className="text-cyan-400 font-semibold">{m.id}</span>
                  <span className="text-slate-400 ml-1.5 truncate text-[11px]">{m.name}</span>
                </div>
                <span className="text-slate-200 font-semibold tabular-nums text-[11px] shrink-0">
                  {m.count}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Top IP & Domain High-Risk Trackers */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Top Malicious IPs */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3">
            <h3 className="text-xs font-semibold text-slate-200">
              Top Malicious IP Addresses
            </h3>
            <button
              type="button"
              onClick={() => handleDrilldownToSPL('index=threat_intel ioc_type=IPv4 | sort -risk_score')}
              className="text-[11px] font-mono text-emerald-400 hover:underline flex items-center space-x-1"
            >
              <span>Open in Search</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="divide-y divide-slate-800/70">
            {topIPs.map((ip) => (
              <div key={ip.ioc_id} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <button
                    type="button"
                    className="font-mono text-xs font-semibold text-slate-200 hover:text-cyan-400 cursor-pointer"
                    onClick={() => handleInvestigate(ip.ioc_id)}
                  >
                    {ip.ioc_value}
                  </button>
                  <div className="text-[11px] text-slate-400 mt-0.5 flex items-center gap-1.5">
                    <span>{ip.threat_type}</span>
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums">Confidence {ip.confidence}%</span>
                  </div>
                </div>
                <div className="flex items-center space-x-3 shrink-0">
                  <span className="text-xs font-mono font-semibold tabular-nums text-rose-400">
                    Risk {ip.risk_score}
                  </span>
                  <button
                    type="button"
                    onClick={() => handleDrilldownToSPL(`${ip.ioc_value} | sort -timestamp`)}
                    className="text-[11px] font-mono text-emerald-400 hover:text-emerald-300"
                    title="Search logs for this IP"
                  >
                    SPL
                  </button>
                  <button
                    type="button"
                    onClick={() => handleInvestigate(ip.ioc_id)}
                    className="p-1 text-slate-400 hover:text-cyan-400 transition-colors"
                    title="Investigate"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Top Malicious Domains & Malware Families */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3">
            <h3 className="text-xs font-semibold text-slate-200">
              Top Malicious Domains &amp; Active Malware Families
            </h3>
            <button
              type="button"
              onClick={() => handleDrilldownToSPL('index=threat_intel ioc_type=Domain | sort -risk_score')}
              className="text-[11px] font-mono text-emerald-400 hover:underline flex items-center space-x-1"
            >
              <span>Open in Search</span>
              <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="divide-y divide-slate-800/70">
            {topDomains.map((dom) => (
              <div key={dom.ioc_id} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <button
                    type="button"
                    className="font-mono text-xs font-semibold text-slate-200 hover:text-cyan-400 cursor-pointer"
                    onClick={() => handleInvestigate(dom.ioc_id)}
                  >
                    {defangIOC(dom.ioc_value)}
                  </button>
                  <div className="text-[11px] text-slate-400 mt-0.5 flex items-center gap-1.5">
                    <span>{dom.threat_type}</span>
                    <span aria-hidden="true">·</span>
                    <span>{dom.status}</span>
                  </div>
                </div>
                <div className="flex items-center space-x-3 shrink-0">
                  <span className="text-xs font-mono font-semibold tabular-nums text-amber-400">
                    Risk {dom.risk_score}
                  </span>
                  <button
                    type="button"
                    onClick={() => handleDrilldownToSPL(`${dom.ioc_value} | sort -timestamp`)}
                    className="text-[11px] font-mono text-emerald-400 hover:text-emerald-300"
                    title="Search logs for this domain"
                  >
                    SPL
                  </button>
                  <button
                    type="button"
                    onClick={() => handleInvestigate(dom.ioc_id)}
                    className="p-1 text-slate-400 hover:text-cyan-400 transition-colors"
                    title="Investigate"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
            {malware.slice(0, 2).map((mal) => (
              <div key={mal.malware_id} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <button
                    type="button"
                    className="font-mono text-xs font-semibold text-slate-200 hover:text-cyan-400 cursor-pointer"
                    onClick={() => setActiveTab('malware')}
                  >
                    {mal.malware_name}
                  </button>
                  <div className="text-[11px] text-slate-400 mt-0.5">
                    {mal.family} · {mal.severity}
                  </div>
                </div>
                <span className="text-xs font-mono text-slate-400 tabular-nums shrink-0">
                  {mal.associated_ioc_count || 0} IOCs
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Activity Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">
              Recent IOC Telemetry &amp; Notable Activity
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Latest indicators indexed in the database, with direct SPL search and investigation drilldowns.
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => handleDrilldownToSPL('index=* | sort -timestamp')}
              className="text-xs font-mono text-emerald-400 hover:underline flex items-center space-x-1 whitespace-nowrap"
            >
              <span>Open in SPL Search</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={() => setActiveTab('iocs')}
              className="text-xs font-mono text-cyan-400 hover:underline flex items-center space-x-1 whitespace-nowrap"
            >
              <span>View All IOCs</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/80 text-slate-400 font-mono text-[11px] border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">IOC Indicator</th>
                <th className="py-2.5 px-3 font-medium">Type</th>
                <th className="py-2.5 px-3 font-medium">Threat Type</th>
                <th className="py-2.5 px-3 font-medium">Confidence</th>
                <th className="py-2.5 px-3 font-medium">Risk Score</th>
                <th className="py-2.5 px-3 font-medium">First Seen</th>
                <th className="py-2.5 px-3 font-medium">Last Seen</th>
                <th className="py-2.5 px-3 font-medium">Status</th>
                <th className="py-2.5 px-4 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 font-mono">
              {filteredIOCs.slice(0, 6).map((ioc) => (
                <tr key={ioc.ioc_id} className="hover:bg-slate-800/40 transition-colors">
                  <td className="py-3 px-4 font-semibold text-slate-200">
                    <span className="truncate max-w-[200px] inline-block text-cyan-300" title={ioc.ioc_value}>
                      {ioc.ioc_type === 'Domain' || ioc.ioc_type === 'URL'
                        ? defangIOC(ioc.ioc_value)
                        : ioc.ioc_value}
                    </span>
                  </td>
                  <td className="py-3 px-3 text-slate-400">{ioc.ioc_type}</td>
                  <td className="py-3 px-3 text-slate-300">{ioc.threat_type}</td>
                  <td className="py-3 px-3">
                    <div className="flex items-center space-x-1.5">
                      <div className="w-12 bg-slate-800 h-1.5 rounded-full overflow-hidden">
                        <div
                          className="bg-cyan-400 h-full rounded-full"
                          style={{ width: `${ioc.confidence}%` }}
                        />
                      </div>
                      <span className="text-slate-400 text-[11px] tabular-nums">{ioc.confidence}%</span>
                    </div>
                  </td>
                  <td className="py-3 px-3 tabular-nums">
                    <span
                      className={`font-semibold ${
                        ioc.risk_score >= 76
                          ? 'text-rose-400'
                          : ioc.risk_score >= 51
                          ? 'text-amber-400'
                          : 'text-slate-300'
                      }`}
                    >
                      {ioc.risk_score} / 100
                    </span>
                  </td>
                  <td className="py-3 px-3 text-slate-400 text-[11px] tabular-nums">
                    {ioc.first_seen.split(' ')[0]}
                  </td>
                  <td className="py-3 px-3 text-slate-400 text-[11px] tabular-nums">
                    {ioc.last_seen.split(' ')[0]}
                  </td>
                  <td className="py-3 px-3">
                    <span
                      className={`font-medium ${
                        ioc.status === 'Active'
                          ? 'text-emerald-400'
                          : ioc.status === 'Investigating'
                          ? 'text-amber-400'
                          : ioc.status === 'False Positive'
                          ? 'text-sky-400'
                          : 'text-slate-400'
                      }`}
                    >
                      {ioc.status}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-right space-x-2 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => handleDrilldownToSPL(`${ioc.ioc_value} | sort -timestamp`)}
                      className="px-2 py-1 bg-emerald-950/60 hover:bg-emerald-900/70 text-emerald-300 border border-emerald-800/80 rounded text-xs transition-colors"
                    >
                      SPL
                    </button>
                    <button
                      type="button"
                      onClick={() => handleInvestigate(ioc.ioc_id)}
                      className="px-2.5 py-1 bg-cyan-950/70 hover:bg-cyan-900 text-cyan-300 border border-cyan-800/80 rounded text-xs transition-colors"
                    >
                      Investigate
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
