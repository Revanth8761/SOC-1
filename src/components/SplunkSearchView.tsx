import React, { useMemo, useState } from 'react';
import {
  Search,
  Clock,
  Play,
  ChevronRight,
  ChevronDown,
  BarChart3,
  List,
  Table2,
  Plus,
  ExternalLink,
  ShieldAlert,
  Download,
  RotateCcw,
  Radio,
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import {
  buildUnifiedSplunkEvents,
  executeSPLQuery,
  SPL_PRESETS,
  SplunkEvent,
  TimeRangeKey,
} from '../utils/splEngine';
import { defangIOC } from '../utils/normalizer';

const TIME_RANGE_OPTIONS: { key: TimeRangeKey; label: string }[] = [
  { key: '15m', label: 'Last 15 minutes' },
  { key: '4h', label: 'Last 4 hours' },
  { key: '24h', label: 'Last 24 hours' },
  { key: '7d', label: 'Last 7 days' },
  { key: 'all', label: 'All time' },
];

export const SplunkSearchView: React.FC = () => {
  const {
    alerts,
    iocs,
    incidents,
    auditLogs,
    timeline,
    splQuery,
    setSplQuery,
    setSelectedIOCId,
    setSelectedIncidentId,
    setActiveTab,
    addAlert,
    escalateAlertToIncident,
    logAuditAction,
  } = useSOC();

  const [draftQuery, setDraftQuery] = useState<string>(splQuery);
  const [timeRange, setTimeRange] = useState<TimeRangeKey>('all');
  const [activeResultTab, setActiveResultTab] = useState<'events' | 'statistics' | 'visualization'>('events');
  const [expandedEventIds, setExpandedEventIds] = useState<Record<string, boolean>>({});
  const [expandedFields, setExpandedFields] = useState<Record<string, boolean>>({
    index: true,
    sourcetype: true,
    severity: true,
    src_ip: true,
  });
  const [streamNotice, setStreamNotice] = useState<string | null>(null);

  // Sync draft query if drilled down from Dashboard
  React.useEffect(() => {
    setDraftQuery(splQuery);
  }, [splQuery]);

  const allEvents = useMemo(
    () => buildUnifiedSplunkEvents(alerts, iocs, incidents, auditLogs, timeline),
    [alerts, iocs, incidents, auditLogs, timeline]
  );

  const splResult = useMemo(
    () => executeSPLQuery(splQuery, allEvents, timeRange),
    [splQuery, allEvents, timeRange]
  );

  // Switch automatically to Statistics when user executes a stats/top/table pipe
  React.useEffect(() => {
    if (splResult.mode === 'stats' || splResult.mode === 'table') {
      setActiveResultTab('statistics');
    }
  }, [splResult.mode, splQuery]);

  const handleRunSearch = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const cleaned = draftQuery.trim() || 'index=* | sort -timestamp';
    setSplQuery(cleaned);
    logAuditAction('SPL_SEARCH_EXECUTED', 'SEARCH', 'SPL', `Query: ${cleaned} [${timeRange}]`);
  };

  const handleSelectPreset = (query: string) => {
    setDraftQuery(query);
    setSplQuery(query);
    if (!query.includes('| stats') && !query.includes('| top') && !query.includes('| table')) {
      setActiveResultTab('events');
    }
  };

  const handleAppendFieldFilter = (field: string, value: string) => {
    const formattedVal = /\s/.test(value) ? `"${value}"` : value;
    const token = `${field}=${formattedVal}`;
    const pipeIdx = draftQuery.indexOf('|');
    let updated: string;
    if (pipeIdx !== -1) {
      const head = draftQuery.slice(0, pipeIdx).trim();
      const tail = draftQuery.slice(pipeIdx).trim();
      updated = `${head} ${token} ${tail}`;
    } else {
      updated = `${draftQuery.trim()} ${token}`.trim();
    }
    setDraftQuery(updated);
    setSplQuery(updated);
  };

  const toggleExpandEvent = (id: string) => {
    setExpandedEventIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const toggleFieldGroup = (field: string) => {
    setExpandedFields((prev) => ({ ...prev, [field]: !prev[field] }));
  };

  const handleSimulateLiveEvent = () => {
    const samples = [
      {
        ioc_id: 1,
        source: 'Zeek' as const,
        alert_type: 'C2 Beacon Outbound',
        description: 'Live Zeek sensor detected encrypted beacon to known Cobalt Strike server 185.220.101.5.',
        severity: 'Critical' as const,
        source_ip: '10.0.14.88',
        destination_ip: '185.220.101.5',
        hostname: 'hr-laptop-19.corp',
        raw_log: `{"ts":${Math.floor(Date.now() / 1000)},"uid":"CLive${Math.floor(Math.random() * 900 + 100)}","id.orig_h":"10.0.14.88","id.resp_h":"185.220.101.5","id.resp_p":443,"proto":"tcp","service":"ssl","conn_state":"SF"}`,
      },
      {
        ioc_id: 2,
        source: 'Wazuh' as const,
        alert_type: 'Malicious DNS Query',
        description: 'Wazuh agent intercepted DNS lookup for fast-flux C2 domain apt-update-cloud.top.',
        severity: 'High' as const,
        source_ip: '10.0.8.32',
        destination_ip: '192.168.1.1',
        hostname: 'eng-build-02.corp',
        raw_log: `timestamp="${new Date().toISOString()}" agent="eng-build-02" rule_id="100234" query="apt-update-cloud.top" src_ip="10.0.8.32" action="ALERT"`,
      },
      {
        ioc_id: 4,
        source: 'Syslog' as const,
        alert_type: 'Suspicious Egress Flow',
        description: 'Perimeter firewall flagged outbound transfer to staging server 91.240.118.172 on port 8443.',
        severity: 'High' as const,
        source_ip: '192.168.20.18',
        destination_ip: '91.240.118.172',
        hostname: 'pa-fw-edge-01',
        raw_log: `${new Date().toISOString()} PA-FW01 TRAFFIC-ALLOW src=192.168.20.18 dst=91.240.118.172 dport=8443 proto=TCP bytes=481920`,
      },
    ];
    const picked = samples[Math.floor(Math.random() * samples.length)];
    addAlert({
      ...picked,
      incident_id: null,
      status: 'Correlated',
    });
    setStreamNotice(`Ingested live ${picked.source} event from ${picked.hostname}`);
    setTimeout(() => setStreamNotice(null), 3000);
  };

  const handleExportJSON = () => {
    const payload = JSON.stringify(splResult.events.slice(0, 100), null, 2);
    const blob = new Blob([payload], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `splunk_search_export_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDrillToIOC = (iocId?: number) => {
    if (!iocId) return;
    setSelectedIOCId(iocId);
    setActiveTab('investigation');
  };

  const handleEscalateFromEvent = (evt: SplunkEvent) => {
    if (!evt.alert_id) return;
    const inc = escalateAlertToIncident(
      evt.alert_id,
      `SPL Escalation: ${evt.fields.alert_type || evt.sourcetype}`,
      evt._raw
    );
    setSelectedIncidentId(inc.incident_id);
    setActiveTab('incidents');
  };

  const maxBucketTotal = Math.max(1, ...splResult.timelineBuckets.map((b) => b.total));

  const chartStatsRows = useMemo(() => {
    if (splResult.statsRows.length > 0) return splResult.statsRows;
    // Fallback automatic aggregation by severity/index for Visualization tab
    const counts = new Map<string, number>();
    splResult.events.forEach((e) => {
      const k = `${e.index} · ${e.severity}`;
      counts.set(k, (counts.get(k) || 0) + 1);
    });
    const total = Math.max(1, splResult.events.length);
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([k, count]) => ({
        groupValues: { source_severity: k },
        count,
        percent: Math.round((count / total) * 1000) / 10,
      }));
  }, [splResult.statsRows, splResult.events]);

  return (
    <div className="p-6 space-y-5 max-w-[1700px] mx-auto">
      {/* Top Search & Reporting Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            Log Search &amp; SPL Console
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Query raw Zeek, Wazuh, Syslog, threat intelligence, and notable incidents using Splunk Processing Language (SPL).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {streamNotice && (
            <span className="text-xs font-mono text-emerald-400 px-2.5 py-1 bg-emerald-950/50 border border-emerald-800/60 rounded-lg">
              {streamNotice}
            </span>
          )}
          <button
            onClick={handleSimulateLiveEvent}
            className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 text-xs font-medium flex items-center space-x-1.5 transition-colors whitespace-nowrap shrink-0"
          >
            <Radio className="w-3.5 h-3.5 text-emerald-400" />
            <span>Ingest Live Event</span>
          </button>
          <button
            onClick={handleExportJSON}
            className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 text-xs font-medium flex items-center space-x-1.5 transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Splunk SPL Search Bar + Time Range Picker */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
        <form onSubmit={handleRunSearch} className="flex flex-col md:flex-row gap-2.5">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-emerald-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={draftQuery}
              onChange={(e) => setDraftQuery(e.target.value)}
              placeholder='index=zeek severity=Critical | stats count by threat_type'
              className="w-full bg-slate-950 border border-slate-700 focus:border-emerald-500 focus:ring-1 focus:ring-emerald-500/30 rounded-lg pl-10 pr-24 py-2.5 text-xs font-mono text-emerald-300 placeholder-slate-500 focus:outline-none transition-colors"
              aria-label="SPL Search Query"
            />
            {draftQuery !== 'index=* | sort -timestamp' && (
              <button
                type="button"
                onClick={() => handleSelectPreset('index=* | sort -timestamp')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[11px] font-mono text-slate-400 hover:text-slate-200 flex items-center space-x-1 px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800"
                title="Reset query"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Reset</span>
              </button>
            )}
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div className="relative flex items-center">
              <Clock className="w-3.5 h-3.5 text-slate-400 absolute left-3 pointer-events-none" />
              <select
                value={timeRange}
                onChange={(e) => setTimeRange(e.target.value as TimeRangeKey)}
                className="bg-slate-950 border border-slate-700 text-slate-200 text-xs font-medium rounded-lg pl-8 pr-8 py-2.5 focus:outline-none focus:border-emerald-500 cursor-pointer"
                aria-label="Time Range"
              >
                {TIME_RANGE_OPTIONS.map((opt) => (
                  <option key={opt.key} value={opt.key}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="submit"
              className="px-4 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-semibold text-xs flex items-center space-x-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>Run Search</span>
            </button>
          </div>
        </form>

        {/* Preset SPL Quick Queries */}
        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          <span className="text-[11px] text-slate-500 mr-1">Saved searches:</span>
          {SPL_PRESETS.map((preset) => {
            const isSelected = splQuery === preset.query;
            return (
              <button
                key={preset.label}
                type="button"
                onClick={() => handleSelectPreset(preset.query)}
                title={preset.description}
                className={`px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 border ${
                  isSelected
                    ? 'bg-emerald-950/70 text-emerald-300 border-emerald-700/70'
                    : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200 hover:border-slate-700'
                }`}
              >
                {preset.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Results Summary Bar + View Tabs */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs text-slate-400 font-mono tabular-nums">
            <span className="text-slate-100 font-semibold">
              {splResult.events.length} events
            </span>
            <span aria-hidden="true">·</span>
            <span>Scanned {allEvents.length} indexed records</span>
            <span aria-hidden="true">·</span>
            <span>{splResult.executionMs} ms</span>
          </div>

          {/* Segmented Results Mode Tabs */}
          <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg self-start sm:self-auto">
            <button
              type="button"
              onClick={() => setActiveResultTab('events')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center space-x-1.5 transition-colors whitespace-nowrap shrink-0 ${
                activeResultTab === 'events'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <List className="w-3.5 h-3.5" />
              <span>Events ({splResult.events.length})</span>
            </button>
            <button
              type="button"
              onClick={() => setActiveResultTab('statistics')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center space-x-1.5 transition-colors whitespace-nowrap shrink-0 ${
                activeResultTab === 'statistics'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Table2 className="w-3.5 h-3.5" />
              <span>
                Statistics ({splResult.mode === 'table' ? splResult.tableRows.length : chartStatsRows.length})
              </span>
            </button>
            <button
              type="button"
              onClick={() => setActiveResultTab('visualization')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium flex items-center space-x-1.5 transition-colors whitespace-nowrap shrink-0 ${
                activeResultTab === 'visualization'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <BarChart3 className="w-3.5 h-3.5" />
              <span>Visualization</span>
            </button>
          </div>
        </div>

        {/* Splunk Event Timeline Histogram */}
        {splResult.timelineBuckets.length > 0 && (
          <div className="px-4 py-3 border-b border-slate-800 bg-slate-950/60">
            <div className="flex items-center justify-between mb-2">
              <span className="text-[11px] font-medium text-slate-400">
                Event timeline distribution
              </span>
              <div className="flex items-center gap-3 text-[11px] text-slate-400 font-mono">
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-xs bg-rose-500 inline-block" />
                  Critical
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-xs bg-amber-500 inline-block" />
                  High
                </span>
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-xs bg-emerald-500 inline-block" />
                  Normal / Info
                </span>
              </div>
            </div>

            <div className="h-24 flex items-end gap-1 pt-3">
              {splResult.timelineBuckets.map((bucket, idx) => {
                const heightPct = bucket.total > 0 ? Math.max(8, Math.round((bucket.total / maxBucketTotal) * 100)) : 2;
                return (
                  <div
                    key={idx}
                    className="flex-1 flex flex-col items-center group relative h-full justify-end"
                    title={`${bucket.fullRange}: ${bucket.total} event(s) (${bucket.critical} critical, ${bucket.high} high)`}
                  >
                    {bucket.total > 0 && (
                      <span className="text-[10px] font-mono tabular-nums text-slate-300 opacity-0 group-hover:opacity-100 transition-opacity mb-0.5">
                        {bucket.total}
                      </span>
                    )}
                    <div
                      className="w-full rounded-t-xs overflow-hidden flex flex-col justify-end bg-slate-800/40 transition-opacity group-hover:opacity-90"
                      style={{ height: `${heightPct}%` }}
                    >
                      {bucket.total === 0 ? (
                        <div className="w-full h-full bg-slate-800/60" />
                      ) : (
                        <>
                          {bucket.critical > 0 && (
                            <div
                              className="w-full bg-rose-500"
                              style={{ height: `${(bucket.critical / bucket.total) * 100}%` }}
                            />
                          )}
                          {bucket.high > 0 && (
                            <div
                              className="w-full bg-amber-500"
                              style={{ height: `${(bucket.high / bucket.total) * 100}%` }}
                            />
                          )}
                          {bucket.other > 0 && (
                            <div
                              className="w-full bg-emerald-500"
                              style={{ height: `${(bucket.other / bucket.total) * 100}%` }}
                            />
                          )}
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="flex justify-between text-[10px] font-mono tabular-nums text-slate-500 mt-1.5">
              <span>{splResult.timelineBuckets[0]?.label}</span>
              <span>{splResult.timelineBuckets[Math.floor(splResult.timelineBuckets.length / 2)]?.label}</span>
              <span>{splResult.timelineBuckets[splResult.timelineBuckets.length - 1]?.label}</span>
            </div>
          </div>
        )}

        {/* Main Split: Left Field Sidebar + Right Results Viewport */}
        <div className="flex flex-col lg:flex-row min-h-[480px]">
          {/* Left Interesting Fields Panel */}
          <div className="w-full lg:w-64 border-b lg:border-b-0 lg:border-r border-slate-800 bg-slate-950/40 p-3 space-y-2 shrink-0">
            <div className="flex items-center justify-between pb-1.5 border-b border-slate-800/80">
              <span className="text-xs font-semibold text-slate-200">Interesting Fields</span>
              <span className="text-[11px] font-mono tabular-nums text-slate-500">
                {splResult.fieldSummaries.length}
              </span>
            </div>

            {splResult.fieldSummaries.length === 0 ? (
              <p className="text-xs text-slate-500 py-4 text-center">No extracted fields</p>
            ) : (
              <div className="space-y-1">
                {splResult.fieldSummaries.map((fs) => {
                  const isOpen = !!expandedFields[fs.field];
                  return (
                    <div key={fs.field} className="border-b border-slate-800/50 pb-1.5">
                      <button
                        type="button"
                        onClick={() => toggleFieldGroup(fs.field)}
                        className="w-full flex items-center justify-between py-1 text-left text-xs hover:text-emerald-300 transition-colors"
                      >
                        <span className="flex items-center space-x-1.5 font-mono text-slate-300">
                          {isOpen ? (
                            <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
                          )}
                          <span>{fs.field}</span>
                        </span>
                        <span className="text-[11px] font-mono tabular-nums text-slate-500">
                          {fs.distinctCount}
                        </span>
                      </button>

                      {isOpen && (
                        <div className="pl-5 pr-1 pt-1 space-y-1">
                          {fs.topValues.map((tv) => (
                            <button
                              key={tv.value}
                              type="button"
                              onClick={() => handleAppendFieldFilter(fs.field, tv.value)}
                              className="w-full flex items-center justify-between text-[11px] font-mono text-slate-400 hover:text-emerald-300 hover:bg-slate-900 rounded px-1.5 py-0.5 transition-colors group"
                              title={`Add ${fs.field}=${tv.value} to search`}
                            >
                              <span className="truncate max-w-[130px] flex items-center space-x-1">
                                <Plus className="w-2.5 h-2.5 opacity-0 group-hover:opacity-100 text-emerald-400 shrink-0" />
                                <span className="truncate">{tv.value}</span>
                              </span>
                              <span className="tabular-nums text-slate-500 shrink-0">
                                {tv.count} ({tv.percent}%)
                              </span>
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Right Results Viewport */}
          <div className="flex-1 overflow-x-auto">
            {splResult.events.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-16 px-6 text-center">
                <Search className="w-8 h-8 text-slate-600 mb-3" />
                <p className="text-sm font-medium text-slate-200">No matching events found</p>
                <p className="text-xs text-slate-400 mt-1 max-w-md">
                  No logs or indicators matched your SPL query in the selected time window. Try widening the time range or resetting the search filter.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setTimeRange('all');
                    handleSelectPreset('index=* | sort -timestamp');
                  }}
                  className="mt-4 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 text-xs font-semibold transition-colors"
                >
                  Reset to All Time
                </button>
              </div>
            ) : activeResultTab === 'events' ? (
              <div className="divide-y divide-slate-800/80">
                {splResult.events.map((evt) => {
                  const isExpanded = !!expandedEventIds[evt.id];
                  const sevTextClass =
                    evt.severity === 'Critical'
                      ? 'text-rose-400'
                      : evt.severity === 'High'
                      ? 'text-amber-400'
                      : evt.severity === 'Medium'
                      ? 'text-sky-400'
                      : 'text-emerald-400';

                  return (
                    <div
                      key={evt.id}
                      className="p-3.5 hover:bg-slate-950/60 transition-colors"
                    >
                      <div className="flex items-start gap-2.5">
                        <button
                          type="button"
                          onClick={() => toggleExpandEvent(evt.id)}
                          className="mt-0.5 p-0.5 text-slate-500 hover:text-slate-200 transition-colors shrink-0"
                          aria-label="Toggle event fields"
                        >
                          {isExpanded ? (
                            <ChevronDown className="w-4 h-4" />
                          ) : (
                            <ChevronRight className="w-4 h-4" />
                          )}
                        </button>

                        <div className="flex-1 min-w-0 space-y-1.5">
                          {/* Event Header Metadata (Unboxed, clean separators) */}
                          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                            <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums">
                              <span className="text-slate-300 font-medium">{evt._time}</span>
                              <span className="text-slate-600" aria-hidden="true">·</span>
                              <span className={`font-semibold ${sevTextClass}`}>{evt.severity}</span>
                              <span className="text-slate-600" aria-hidden="true">·</span>
                              <span className="text-emerald-400">index={evt.index}</span>
                              <span className="text-slate-600" aria-hidden="true">·</span>
                              <span className="text-slate-400">sourcetype={evt.sourcetype}</span>
                              <span className="text-slate-600" aria-hidden="true">·</span>
                              <span className="text-slate-400">host={evt.host}</span>
                            </div>

                            <div className="flex items-center gap-2 shrink-0">
                              {evt.ioc_id && (
                                <button
                                  type="button"
                                  onClick={() => handleDrillToIOC(evt.ioc_id)}
                                  className="text-[11px] font-medium text-cyan-400 hover:text-cyan-300 flex items-center space-x-1 whitespace-nowrap"
                                >
                                  <ExternalLink className="w-3 h-3" />
                                  <span>Investigate IOC</span>
                                </button>
                              )}
                              {evt.alert_id && !evt.incident_id && (
                                <button
                                  type="button"
                                  onClick={() => handleEscalateFromEvent(evt)}
                                  className="text-[11px] font-medium text-amber-400 hover:text-amber-300 flex items-center space-x-1 whitespace-nowrap"
                                >
                                  <ShieldAlert className="w-3 h-3" />
                                  <span>Escalate</span>
                                </button>
                              )}
                            </div>
                          </div>

                          {/* Raw Log Line */}
                          <div className="font-mono text-xs text-slate-300 bg-slate-950/90 border border-slate-800/80 rounded-lg px-3 py-2 break-all leading-relaxed">
                            {evt.ioc_type === 'URL' || evt.ioc_type === 'Domain'
                              ? defangIOC(evt._raw)
                              : evt._raw}
                          </div>

                          {/* Expanded Key-Value Extracted Fields */}
                          {isExpanded && (
                            <div className="pt-2 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-x-6 gap-y-1.5 text-xs font-mono bg-slate-950/40 p-3 rounded-lg border border-slate-800/60">
                              {Object.entries(evt.fields).map(([k, v]) => (
                                <div key={k} className="flex items-baseline justify-between gap-2 border-b border-slate-800/40 pb-1">
                                  <span className="text-slate-500">{k}</span>
                                  <button
                                    type="button"
                                    onClick={() => handleAppendFieldFilter(k, String(v))}
                                    className="text-emerald-300 hover:underline truncate max-w-[200px] text-right"
                                    title={`Filter by ${k}=${v}`}
                                  >
                                    {k === 'ioc_value' && (evt.ioc_type === 'URL' || evt.ioc_type === 'Domain')
                                      ? defangIOC(String(v))
                                      : String(v)}
                                  </button>
                                </div>
                              ))}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : activeResultTab === 'statistics' ? (
              <div className="p-4">
                {splResult.mode === 'table' ? (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                      <tr>
                        {splResult.tableColumns.map((col) => (
                          <th key={col} className="py-2.5 px-3 font-medium">
                            {col}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {splResult.tableRows.map((row, rIdx) => (
                        <tr key={rIdx} className="hover:bg-slate-950/60">
                          {splResult.tableColumns.map((col) => (
                            <td key={col} className="py-2.5 px-3 text-slate-200 tabular-nums">
                              {col === 'ioc_value' && String(row[col]).includes('http')
                                ? defangIOC(String(row[col]))
                                : String(row[col])}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <table className="w-full text-left text-xs font-mono">
                    <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                      <tr>
                        {Object.keys(chartStatsRows[0]?.groupValues || { group: '' }).map((col) => (
                          <th key={col} className="py-2.5 px-3 font-medium">
                            {col}
                          </th>
                        ))}
                        <th className="py-2.5 px-3 text-right font-medium">count</th>
                        <th className="py-2.5 px-3 text-right font-medium">percent</th>
                        <th className="py-2.5 px-3 font-medium w-48">distribution</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {chartStatsRows.map((row, idx) => (
                        <tr key={idx} className="hover:bg-slate-950/60">
                          {Object.entries(row.groupValues).map(([k, val]) => (
                            <td key={k} className="py-2.5 px-3 text-emerald-300 font-medium">
                              {val}
                            </td>
                          ))}
                          <td className="py-2.5 px-3 text-right text-slate-100 font-semibold tabular-nums">
                            {row.count}
                          </td>
                          <td className="py-2.5 px-3 text-right text-slate-400 tabular-nums">
                            {row.percent}%
                          </td>
                          <td className="py-2.5 px-3">
                            <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
                              <div
                                className="h-full bg-emerald-500 rounded-full"
                                style={{ width: `${row.percent}%` }}
                              />
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            ) : (
              /* Visualization Tab */
              <div className="p-6 space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                  <h3 className="text-sm font-semibold text-slate-200">
                    SPL Aggregation Bar Chart
                  </h3>
                  <span className="text-xs font-mono text-slate-400 tabular-nums">
                    {chartStatsRows.length} series
                  </span>
                </div>
                <div className="space-y-3 pt-2">
                  {chartStatsRows.map((row, idx) => {
                    const label = Object.values(row.groupValues).join(' / ') || 'Total';
                    return (
                      <div key={idx} className="space-y-1">
                        <div className="flex justify-between text-xs font-mono">
                          <span className="text-slate-200">{label}</span>
                          <span className="text-emerald-400 tabular-nums">
                            {row.count} ({row.percent}%)
                          </span>
                        </div>
                        <div className="w-full h-6 bg-slate-950 border border-slate-800 rounded-md overflow-hidden">
                          <div
                            className="h-full bg-emerald-600/80 border-r border-emerald-400 transition-all"
                            style={{ width: `${Math.max(4, row.percent)}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
