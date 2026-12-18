import { Alert, AuditLog, Incident, IOC, TimelineEvent } from '../types';

export type TimeRangeKey = '15m' | '4h' | '24h' | '7d' | 'all';

export interface SplunkEvent {
  id: string;
  _time: string;
  timestampMs: number;
  index: 'zeek' | 'wazuh' | 'syslog' | 'threat_intel' | 'notable' | 'audit';
  sourcetype: string;
  host: string;
  source: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
  status: string;
  src_ip?: string;
  dest_ip?: string;
  ioc_value?: string;
  ioc_type?: string;
  threat_type?: string;
  risk_score?: number;
  alert_id?: number;
  ioc_id?: number;
  incident_id?: number | null;
  user?: string;
  action?: string;
  _raw: string;
  fields: Record<string, string | number>;
}

export interface SplunkStatsRow {
  groupValues: Record<string, string>;
  count: number;
  percent: number;
}

export interface SplunkFieldSummary {
  field: string;
  distinctCount: number;
  topValues: { value: string; count: number; percent: number }[];
}

export interface TimelineBucket {
  label: string;
  fullRange: string;
  total: number;
  critical: number;
  high: number;
  other: number;
}

export interface SPLResult {
  events: SplunkEvent[];
  totalBeforePipe: number;
  mode: 'events' | 'stats' | 'table';
  statsColumns: string[];
  statsRows: SplunkStatsRow[];
  tableColumns: string[];
  tableRows: Record<string, string | number>[];
  fieldSummaries: SplunkFieldSummary[];
  timelineBuckets: TimelineBucket[];
  executionMs: number;
  error?: string;
}

function parseTimestampMs(ts: string): number {
  if (!ts) return Date.now();
  const normalized = ts.includes('T') ? ts : ts.replace(' ', 'T') + 'Z';
  const parsed = Date.parse(normalized);
  if (!Number.isNaN(parsed)) return parsed;
  const fallback = Date.parse(ts);
  return Number.isNaN(fallback) ? Date.now() : fallback;
}

export function buildUnifiedSplunkEvents(
  alerts: Alert[],
  iocs: IOC[],
  incidents: Incident[],
  auditLogs: AuditLog[],
  timeline: TimelineEvent[]
): SplunkEvent[] {
  const events: SplunkEvent[] = [];

  // 1. Telemetry Alerts (zeek / wazuh / syslog)
  alerts.forEach((a) => {
    const srcLower = a.source.toLowerCase();
    const index: SplunkEvent['index'] =
      srcLower === 'zeek' ? 'zeek' : srcLower === 'wazuh' ? 'wazuh' : 'syslog';
    const sourcetype =
      srcLower === 'zeek'
        ? 'zeek:conn'
        : srcLower === 'wazuh'
        ? 'wazuh:alerts'
        : 'pan:syslog';
    const linkedIOC = iocs.find((i) => i.ioc_id === a.ioc_id);
    const raw =
      a.raw_log ||
      `${a.timestamp} host=${a.hostname || 'unknown'} source=${a.source} severity=${a.severity} src_ip=${a.source_ip || '-'} dest_ip=${a.destination_ip || '-'} msg="${a.description}"`;

    const fields: Record<string, string | number> = {
      index,
      sourcetype,
      host: a.hostname || 'soc-sensor-01',
      source: a.source,
      severity: a.severity,
      status: a.status,
      alert_type: a.alert_type,
      alert_id: a.alert_id,
    };
    if (a.source_ip) fields.src_ip = a.source_ip;
    if (a.destination_ip) fields.dest_ip = a.destination_ip;
    if (linkedIOC) {
      fields.ioc_value = linkedIOC.ioc_value;
      fields.ioc_type = linkedIOC.ioc_type;
      fields.threat_type = linkedIOC.threat_type;
      fields.risk_score = linkedIOC.risk_score;
    }

    events.push({
      id: `alert-${a.alert_id}`,
      _time: a.timestamp,
      timestampMs: parseTimestampMs(a.timestamp),
      index,
      sourcetype,
      host: a.hostname || 'soc-sensor-01',
      source: a.source,
      severity: a.severity,
      status: a.status,
      src_ip: a.source_ip,
      dest_ip: a.destination_ip,
      ioc_value: linkedIOC?.ioc_value,
      ioc_type: linkedIOC?.ioc_type,
      threat_type: linkedIOC?.threat_type,
      risk_score: linkedIOC?.risk_score,
      alert_id: a.alert_id,
      ioc_id: a.ioc_id ?? undefined,
      incident_id: a.incident_id,
      _raw: raw,
      fields,
    });
  });

  // 2. Threat Intelligence IOCs (index=threat_intel)
  iocs.forEach((i) => {
    const raw = `{"_time":"${i.last_seen}","index":"threat_intel","ioc_id":${i.ioc_id},"ioc_type":"${i.ioc_type}","ioc_value":"${i.ioc_value}","threat_type":"${i.threat_type}","severity":"${i.severity}","risk_score":${i.risk_score},"confidence":${i.confidence},"status":"${i.status}","feed":"${i.source}"}`;
    events.push({
      id: `ioc-${i.ioc_id}`,
      _time: i.last_seen,
      timestampMs: parseTimestampMs(i.last_seen),
      index: 'threat_intel',
      sourcetype: 'threatintel:ioc',
      host: 'ti-aggregator-01',
      source: i.source,
      severity: i.severity,
      status: i.status,
      ioc_value: i.ioc_value,
      ioc_type: i.ioc_type,
      threat_type: i.threat_type,
      risk_score: i.risk_score,
      ioc_id: i.ioc_id,
      _raw: raw,
      fields: {
        index: 'threat_intel',
        sourcetype: 'threatintel:ioc',
        host: 'ti-aggregator-01',
        source: i.source,
        severity: i.severity,
        status: i.status,
        ioc_type: i.ioc_type,
        ioc_value: i.ioc_value,
        threat_type: i.threat_type,
        risk_score: i.risk_score,
        confidence: i.confidence,
      },
    });
  });

  // 3. Notable Incidents (index=notable)
  incidents.forEach((inc) => {
    const raw = `${inc.updated_at} incident_number=${inc.incident_number} severity=${inc.severity} status="${inc.status}" assigned_to="${inc.assigned_to || 'Unassigned'}" title="${inc.title}"`;
    events.push({
      id: `inc-${inc.incident_id}`,
      _time: inc.updated_at,
      timestampMs: parseTimestampMs(inc.updated_at),
      index: 'notable',
      sourcetype: 'es:notable_event',
      host: 'soc-case-manager',
      source: 'IncidentResponse',
      severity: inc.severity,
      status: inc.status,
      incident_id: inc.incident_id,
      user: inc.assigned_to,
      _raw: raw,
      fields: {
        index: 'notable',
        sourcetype: 'es:notable_event',
        host: 'soc-case-manager',
        source: 'IncidentResponse',
        severity: inc.severity,
        status: inc.status,
        incident_number: inc.incident_number,
        assigned_to: inc.assigned_to || 'Unassigned',
      },
    });
  });

  // 4. Audit Trail Events (index=audit)
  auditLogs.forEach((log) => {
    const raw = `${log.timestamp} user=${log.username} src_ip=${log.ip_address} action=${log.action} object=${log.object_type}:${log.object_id} details="${log.details || ''}"`;
    events.push({
      id: `audit-${log.log_id}`,
      _time: log.timestamp,
      timestampMs: parseTimestampMs(log.timestamp),
      index: 'audit',
      sourcetype: 'soc:audit_trail',
      host: 'soc-auth-01',
      source: 'RBAC-Audit',
      severity: log.action.includes('DELETE') || log.action.includes('ESCALATED') ? 'High' : 'Info',
      status: log.action,
      src_ip: log.ip_address,
      user: log.username,
      action: log.action,
      _raw: raw,
      fields: {
        index: 'audit',
        sourcetype: 'soc:audit_trail',
        host: 'soc-auth-01',
        source: 'RBAC-Audit',
        severity: log.action.includes('DELETE') || log.action.includes('ESCALATED') ? 'High' : 'Info',
        status: log.action,
        user: log.username,
        src_ip: log.ip_address,
        action: log.action,
        object_type: log.object_type,
      },
    });
  });

  // 5. Attack Timeline Events (index=zeek / wazuh correlation)
  timeline.forEach((evt) => {
    const index: SplunkEvent['index'] =
      evt.category === 'Network' || evt.category === 'Correlation' ? 'zeek' : 'wazuh';
    const raw = `${evt.timestamp} category=${evt.category} title="${evt.title}" ioc="${evt.ioc_referenced || 'none'}" detail="${evt.detail}"`;
    events.push({
      id: `tl-${evt.event_id}`,
      _time: evt.timestamp,
      timestampMs: parseTimestampMs(evt.timestamp),
      index,
      sourcetype: `timeline:${evt.category.toLowerCase()}`,
      host: 'finance-ws-04.corp',
      source: evt.category,
      severity: evt.category === 'Correlation' || evt.category === 'Host' ? 'Critical' : 'Medium',
      status: evt.category,
      ioc_value: evt.ioc_referenced,
      _raw: raw,
      fields: {
        index,
        sourcetype: `timeline:${evt.category.toLowerCase()}`,
        host: 'finance-ws-04.corp',
        source: evt.category,
        severity: evt.category === 'Correlation' || evt.category === 'Host' ? 'Critical' : 'Medium',
        status: evt.category,
        ...(evt.ioc_referenced ? { ioc_value: evt.ioc_referenced } : {}),
      },
    });
  });

  return events.sort((a, b) => b.timestampMs - a.timestampMs);
}

export function filterEventsByTimeRange(
  events: SplunkEvent[],
  range: TimeRangeKey
): SplunkEvent[] {
  if (range === 'all' || events.length === 0) return events;
  const maxMs = Math.max(...events.map((e) => e.timestampMs));
  const durationMap: Record<Exclude<TimeRangeKey, 'all'>, number> = {
    '15m': 15 * 60 * 1000,
    '4h': 4 * 60 * 60 * 1000,
    '24h': 24 * 60 * 60 * 1000,
    '7d': 7 * 24 * 60 * 60 * 1000,
  };
  const cutoff = maxMs - durationMap[range];
  return events.filter((e) => e.timestampMs >= cutoff);
}

function tokenizeClause(clause: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let inQuotes = false;
  let quoteChar = '';
  for (let i = 0; i < clause.length; i++) {
    const ch = clause[i];
    if ((ch === '"' || ch === "'") && !inQuotes) {
      inQuotes = true;
      quoteChar = ch;
      current += ch;
    } else if (ch === quoteChar && inQuotes) {
      inQuotes = false;
      quoteChar = '';
      current += ch;
    } else if (/\s/.test(ch) && !inQuotes) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }
  if (current.length > 0) tokens.push(current);
  return tokens;
}

function matchWildcard(actual: string, pattern: string): boolean {
  const cleanActual = actual.toLowerCase();
  const cleanPattern = pattern.replace(/^["']|["']$/g, '').toLowerCase();
  if (cleanPattern === '*') return true;
  if (!cleanPattern.includes('*')) return cleanActual === cleanPattern;
  const escaped = cleanPattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`).test(cleanActual);
}

function evaluateSingleToken(event: SplunkEvent, token: string): boolean {
  const cmpMatch = token.match(/^([a-zA-Z0-9_.]+)(!=|>=|<=|=|>|<)(.+)$/);
  if (cmpMatch) {
    const [, rawKey, op, rawVal] = cmpMatch;
    const key = rawKey.toLowerCase();
    const cleanVal = rawVal.replace(/^["']|["']$/g, '');

    let actualVal: string | number | undefined = undefined;
    if (key in event.fields) {
      actualVal = event.fields[key];
    } else if (key === '_raw' || key === 'raw') {
      actualVal = event._raw;
    } else if (key === 'source_ip') {
      actualVal = event.src_ip;
    } else if (key === 'destination_ip' || key === 'dst_ip') {
      actualVal = event.dest_ip;
    } else {
      const foundKey = Object.keys(event.fields).find((k) => k.toLowerCase() === key);
      if (foundKey) actualVal = event.fields[foundKey];
    }

    if (actualVal === undefined || actualVal === null) {
      return op === '!=';
    }

    if (op === '=' || op === '!=') {
      const matched = matchWildcard(String(actualVal), cleanVal);
      return op === '=' ? matched : !matched;
    }

    const numActual = Number(actualVal);
    const numTarget = Number(cleanVal);
    if (Number.isNaN(numActual) || Number.isNaN(numTarget)) return false;
    if (op === '>') return numActual > numTarget;
    if (op === '<') return numActual < numTarget;
    if (op === '>=') return numActual >= numTarget;
    if (op === '<=') return numActual <= numTarget;
    return false;
  }

  // Plain keyword search across _raw and fields
  const needle = token.replace(/^["']|["']$/g, '').toLowerCase();
  if (!needle || needle === '*') return true;
  if (event._raw.toLowerCase().includes(needle)) return true;
  return Object.values(event.fields).some((v) => String(v).toLowerCase().includes(needle));
}

function evaluateSearchClause(events: SplunkEvent[], searchClause: string): SplunkEvent[] {
  const trimmed = searchClause.trim();
  if (!trimmed || trimmed === '*' || trimmed === 'index=*') return events;

  const tokens = tokenizeClause(trimmed);
  if (tokens.length === 0) return events;

  // Split by OR groups, where within each group tokens are ANDed (and NOT negates next token)
  const orGroups: string[][] = [[]];
  for (const tok of tokens) {
    if (tok.toUpperCase() === 'OR') {
      orGroups.push([]);
    } else if (tok.toUpperCase() !== 'AND') {
      orGroups[orGroups.length - 1].push(tok);
    }
  }

  return events.filter((evt) =>
    orGroups.some((andGroup) => {
      if (andGroup.length === 0) return false;
      let negateNext = false;
      for (const tok of andGroup) {
        if (tok.toUpperCase() === 'NOT') {
          negateNext = true;
          continue;
        }
        const matched = evaluateSingleToken(evt, tok);
        if (negateNext ? matched : !matched) {
          return false;
        }
        negateNext = false;
      }
      return true;
    })
  );
}

function buildFieldSummaries(events: SplunkEvent[]): SplunkFieldSummary[] {
  const candidateFields = [
    'index',
    'sourcetype',
    'severity',
    'host',
    'status',
    'src_ip',
    'dest_ip',
    'threat_type',
    'ioc_type',
  ];
  const summaries: SplunkFieldSummary[] = [];

  for (const field of candidateFields) {
    const counts = new Map<string, number>();
    let totalWithField = 0;
    for (const evt of events) {
      const val = evt.fields[field];
      if (val !== undefined && val !== null && String(val).trim() !== '') {
        const strVal = String(val);
        counts.set(strVal, (counts.get(strVal) || 0) + 1);
        totalWithField++;
      }
    }
    if (counts.size > 0) {
      const sorted = Array.from(counts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([value, count]) => ({
          value,
          count,
          percent: Math.round((count / Math.max(totalWithField, 1)) * 100),
        }));
      summaries.push({
        field,
        distinctCount: counts.size,
        topValues: sorted,
      });
    }
  }
  return summaries;
}

function buildTimelineBuckets(events: SplunkEvent[]): TimelineBucket[] {
  if (events.length === 0) return [];
  const timestamps = events.map((e) => e.timestampMs);
  const minMs = Math.min(...timestamps);
  const maxMs = Math.max(...timestamps);
  const bucketCount = 16;
  const span = Math.max(maxMs - minMs, 60 * 60 * 1000);
  const step = span / bucketCount;

  const buckets: TimelineBucket[] = Array.from({ length: bucketCount }, (_, idx) => {
    const startMs = minMs + idx * step;
    const d = new Date(startMs);
    const label =
      span > 48 * 60 * 60 * 1000
        ? `${String(d.getUTCMonth() + 1).padStart(2, '0')}/${String(d.getUTCDate()).padStart(2, '0')}`
        : `${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}`;
    const fullRange = `${d.toISOString().replace('T', ' ').substring(0, 16)} UTC`;
    return { label, fullRange, total: 0, critical: 0, high: 0, other: 0 };
  });

  events.forEach((evt) => {
    const idx = Math.min(
      bucketCount - 1,
      Math.max(0, Math.floor(((evt.timestampMs - minMs) / span) * bucketCount))
    );
    buckets[idx].total++;
    if (evt.severity === 'Critical') buckets[idx].critical++;
    else if (evt.severity === 'High') buckets[idx].high++;
    else buckets[idx].other++;
  });

  return buckets;
}

export function executeSPLQuery(
  query: string,
  allEvents: SplunkEvent[],
  timeRange: TimeRangeKey
): SPLResult {
  const startPerf = performance.now();
  const timeFiltered = filterEventsByTimeRange(allEvents, timeRange);

  const segments = query
    .split('|')
    .map((s) => s.trim())
    .filter(Boolean);

  const searchClause = segments[0] || '*';
  let currentEvents = evaluateSearchClause(timeFiltered, searchClause);
  const totalBeforePipe = currentEvents.length;

  let mode: SPLResult['mode'] = 'events';
  let statsColumns: string[] = [];
  let statsRows: SplunkStatsRow[] = [];
  let tableColumns: string[] = [];
  let tableRows: Record<string, string | number>[] = [];

  for (let i = 1; i < segments.length; i++) {
    const cmd = segments[i];
    const lower = cmd.toLowerCase();

    if (lower.startsWith('where ')) {
      const cond = cmd.slice(6).trim();
      currentEvents = evaluateSearchClause(currentEvents, cond);
    } else if (lower.startsWith('head ')) {
      const n = parseInt(cmd.slice(5).trim(), 10);
      if (!Number.isNaN(n) && n > 0) {
        currentEvents = currentEvents.slice(0, n);
        if (mode === 'stats') statsRows = statsRows.slice(0, n);
        if (mode === 'table') tableRows = tableRows.slice(0, n);
      }
    } else if (lower.startsWith('sort ')) {
      const sortArg = cmd.slice(5).trim();
      const desc = sortArg.startsWith('-');
      const field = sortArg.replace(/^[+-]/, '').trim();

      if (mode === 'stats') {
        statsRows = [...statsRows].sort((a, b) => {
          const av = field === 'count' ? a.count : a.groupValues[field] || '';
          const bv = field === 'count' ? b.count : b.groupValues[field] || '';
          if (typeof av === 'number' && typeof bv === 'number') {
            return desc ? bv - av : av - bv;
          }
          return desc
            ? String(bv).localeCompare(String(av))
            : String(av).localeCompare(String(bv));
        });
      } else {
        currentEvents = [...currentEvents].sort((a, b) => {
          if (field === 'timestamp' || field === '_time') {
            return desc ? b.timestampMs - a.timestampMs : a.timestampMs - b.timestampMs;
          }
          const av = a.fields[field] ?? '';
          const bv = b.fields[field] ?? '';
          if (typeof av === 'number' && typeof bv === 'number') {
            return desc ? bv - av : av - bv;
          }
          return desc
            ? String(bv).localeCompare(String(av))
            : String(av).localeCompare(String(bv));
        });
      }
    } else if (lower.startsWith('stats ')) {
      const byMatch = cmd.match(/stats\s+count(?:\s+as\s+\w+)?\s+by\s+(.+)/i);
      if (byMatch) {
        const groupFields = byMatch[1]
          .split(',')
          .map((f) => f.trim())
          .filter(Boolean);
        const groups = new Map<string, { vals: Record<string, string>; count: number }>();

        currentEvents.forEach((evt) => {
          const vals: Record<string, string> = {};
          groupFields.forEach((gf) => {
            vals[gf] = String(evt.fields[gf] ?? '(none)');
          });
          const key = groupFields.map((gf) => vals[gf]).join('||');
          const existing = groups.get(key);
          if (existing) {
            existing.count++;
          } else {
            groups.set(key, { vals, count: 1 });
          }
        });

        const total = Math.max(currentEvents.length, 1);
        statsColumns = [...groupFields, 'count'];
        statsRows = Array.from(groups.values())
          .sort((a, b) => b.count - a.count)
          .map((g) => ({
            groupValues: g.vals,
            count: g.count,
            percent: Math.round((g.count / total) * 1000) / 10,
          }));
        mode = 'stats';
      } else if (lower.includes('count')) {
        statsColumns = ['count'];
        statsRows = [
          {
            groupValues: {},
            count: currentEvents.length,
            percent: 100,
          },
        ];
        mode = 'stats';
      }
    } else if (lower.startsWith('top ')) {
      const parts = cmd.slice(4).trim().split(/\s+/);
      let limit = 10;
      let field = parts[0];
      if (parts[0]?.startsWith('limit=')) {
        limit = parseInt(parts[0].split('=')[1], 10) || 10;
        field = parts[1] || 'severity';
      }
      const counts = new Map<string, number>();
      currentEvents.forEach((evt) => {
        const val = String(evt.fields[field] ?? '(none)');
        counts.set(val, (counts.get(val) || 0) + 1);
      });
      const total = Math.max(currentEvents.length, 1);
      statsColumns = [field, 'count'];
      statsRows = Array.from(counts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, limit)
        .map(([val, count]) => ({
          groupValues: { [field]: val },
          count,
          percent: Math.round((count / total) * 1000) / 10,
        }));
      mode = 'stats';
    } else if (lower.startsWith('table ') || lower.startsWith('fields ')) {
      const colsStr = cmd.replace(/^(table|fields)\s+/i, '');
      const cols = colsStr
        .split(/[\s,]+/)
        .map((c) => c.trim())
        .filter(Boolean);
      tableColumns = cols;
      tableRows = currentEvents.map((evt) => {
        const row: Record<string, string | number> = {};
        cols.forEach((c) => {
          if (c === '_time' || c === 'timestamp') row[c] = evt._time;
          else if (c === '_raw') row[c] = evt._raw;
          else row[c] = evt.fields[c] ?? '—';
        });
        return row;
      });
      mode = 'table';
    }
  }

  return {
    events: currentEvents,
    totalBeforePipe,
    mode,
    statsColumns,
    statsRows,
    tableColumns,
    tableRows,
    fieldSummaries: buildFieldSummaries(currentEvents),
    timelineBuckets: buildTimelineBuckets(currentEvents),
    executionMs: Math.max(1, Math.round(performance.now() - startPerf)),
  };
}

export const SPL_PRESETS: { label: string; query: string; description: string }[] = [
  {
    label: 'All Security Events',
    query: 'index=* | sort -timestamp',
    description: 'Search all correlated logs, IOC feeds, notable incidents, and audit trails',
  },
  {
    label: 'Critical C2 & Ransomware',
    query: 'severity=Critical | sort -timestamp',
    description: 'Filter highest-severity indicators and active compromise detections',
  },
  {
    label: 'Zeek Network Stats',
    query: 'index=zeek | stats count by threat_type',
    description: 'Aggregate Zeek network sensor hits grouped by threat classification',
  },
  {
    label: 'Top Source Hosts',
    query: 'index=* src_ip=* | top src_ip',
    description: 'Rank internal and external IP addresses by telemetry volume',
  },
  {
    label: 'High-Risk Indicators Table',
    query: 'index=threat_intel risk_score>=70 | table ioc_type, ioc_value, threat_type, risk_score, status',
    description: 'Tabular projection of active high-risk IOCs from the threat repository',
  },
  {
    label: 'Wazuh Host Detections',
    query: 'index=wazuh | sort -timestamp',
    description: 'Inspect endpoint file integrity monitoring and host-based alerts',
  },
];
