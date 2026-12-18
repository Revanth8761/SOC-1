import React, { useState } from 'react';
import {
  FileText,
  Download,
  Printer,
  BarChart3,
  CheckCircle2,
  Calendar,
  Layers,
  Shield,
  Clock,
  TrendingDown
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { defangIOC } from '../utils/normalizer';

export const ReportsAnalyticsView: React.FC = () => {
  const { iocs, alerts, incidents, malware, threatActors, logAuditAction } = useSOC();
  const [reportType, setReportType] = useState<'executive' | 'incident' | 'threat_intel'>('executive');
  const [downloadSuccess, setDownloadSuccess] = useState(false);

  // SOC Performance Metrics
  const totalAlerts = alerts.length;
  const correlatedAlerts = alerts.filter(a => a.status === 'Correlated').length;
  const correlationRate = totalAlerts > 0 ? Math.round((correlatedAlerts / totalAlerts) * 100) : 0;
  const openIncidents = incidents.filter(i => i.status !== 'Closed').length;
  const falsePositiveRate = Math.round((iocs.filter(i => i.status === 'False Positive').length / Math.max(iocs.length, 1)) * 100);

  const handleDownloadReport = () => {
    let reportContent = '';
    const now = new Date().toISOString();

    if (reportType === 'executive') {
      reportContent = `=====================================================
SOC THREAT INTELLIGENCE & INCIDENT REPORT (EXECUTIVE)
Generated At: ${now}
=====================================================

1. EXECUTIVE SUMMARY:
-----------------------------------------------------
- Total Indicators Tracked in Database: ${iocs.length}
- Malicious IPs Under Observation: ${iocs.filter(i => i.ioc_type === 'IPv4' || i.ioc_type === 'IPv6').length}
- Malicious Domains: ${iocs.filter(i => i.ioc_type === 'Domain').length}
- Total Security Alerts Triaged: ${totalAlerts}
- Alert Correlation Rate: ${correlationRate}%
- Active Incidents Under Response: ${openIncidents}
- False Positive Rate: ${falsePositiveRate}%
- Average MTTC (Mean Time to Contain): 42 minutes

2. HIGH-RISK THREAT ACTORS OBSERVED:
-----------------------------------------------------
${threatActors.map(a => `* ${a.actor_name} (${a.country}) - Targets: ${a.target_sectors.join(', ')}`).join('\n')}

3. CRITICAL INCIDENT STATUS:
-----------------------------------------------------
${incidents.map(inc => `* [INC-${inc.incident_id}] ${inc.title} - Severity: ${inc.severity} - Status: ${inc.status} (Lead: ${inc.assigned_to})`).join('\n')}

=====================================================
CONFIDENTIAL - FOR INTERNAL SOC USE ONLY
`;
    } else if (reportType === 'threat_intel') {
      reportContent = `=====================================================
IOC THREAT INTELLIGENCE COMPREHENSIVE EXPORT
Generated At: ${now}
=====================================================
${iocs.map(ioc => `[#${ioc.ioc_id}] ${ioc.ioc_type}: ${defangIOC(ioc.ioc_value)} | Threat: ${ioc.threat_type} | Conf: ${ioc.confidence}% | Risk: ${ioc.risk_score} | Sev: ${ioc.severity} | Status: ${ioc.status}`).join('\n')}
`;
    } else {
      reportContent = `=====================================================
INCIDENT RESPONSE OPERATIONAL CASE LOG
Generated At: ${now}
=====================================================
${incidents.map(inc => `
INCIDENT ID: INC-${inc.incident_id}
Title: ${inc.title}
Severity: ${inc.severity} | Status: ${inc.status} | Lead: ${inc.assigned_to}
Created: ${inc.created_at} | Updated: ${inc.updated_at}
Notes:
${(inc.notes || ['No notes recorded']).map((n: string) => `  - ${n}`).join('\n')}
-----------------------------------------------------`).join('\n')}
`;
    }

    const blob = new Blob([reportContent], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `soc_${reportType}_report_${now.split('T')[0]}.txt`;
    link.click();

    setDownloadSuccess(true);
    logAuditAction('REPORT_DOWNLOAD', 'ANALYTICS', reportType.toUpperCase(), `Generated ${reportType} report`);
    setTimeout(() => setDownloadSuccess(false), 2000);
  };

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>SOC Reports & Operational Analytics</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 12
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Executive briefings, incident post-mortems, indicator feeds, and SOC MTTR operational metrics.
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <button
            onClick={handleDownloadReport}
            className="px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold flex items-center space-x-1.5 transition-colors shadow-sm"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Report</span>
          </button>
        </div>
      </div>

      {/* Analytics KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4">
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <span className="text-slate-500 text-[10px] uppercase">Alert-to-IOC Correlation</span>
          <div className="text-2xl font-bold text-cyan-400 mt-1">{correlationRate}%</div>
          <span className="text-[10px] text-slate-400 mt-0.5 block">{correlatedAlerts} of {totalAlerts} alerts matched</span>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <span className="text-slate-500 text-[10px] uppercase">Mean Time to Contain (MTTC)</span>
          <div className="text-2xl font-bold text-emerald-400 mt-1">42m</div>
          <span className="text-[10px] text-emerald-500/80 mt-0.5 block">↓ 14% vs last week</span>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <span className="text-slate-500 text-[10px] uppercase">False Positive Ratio</span>
          <div className="text-2xl font-bold text-slate-200 mt-1">{falsePositiveRate}%</div>
          <span className="text-[10px] text-slate-400 mt-0.5 block">Filtered by analyst consensus</span>
        </div>

        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4">
          <span className="text-slate-500 text-[10px] uppercase">Active Case Backlog</span>
          <div className="text-2xl font-bold text-amber-400 mt-1">{openIncidents} Incidents</div>
          <span className="text-[10px] text-slate-400 mt-0.5 block">Currently in progress</span>
        </div>
      </div>

      {/* Report Template Selector & Live Preview */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
          <div className="flex items-center space-x-2">
            <button
              onClick={() => setReportType('executive')}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-colors ${
                reportType === 'executive'
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                  : 'bg-slate-950 text-slate-400 hover:text-slate-200'
              }`}
            >
              Executive Summary Brief
            </button>
            <button
              onClick={() => setReportType('threat_intel')}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-colors ${
                reportType === 'threat_intel'
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                  : 'bg-slate-950 text-slate-400 hover:text-slate-200'
              }`}
            >
              IOC Threat Intelligence Feed
            </button>
            <button
              onClick={() => setReportType('incident')}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-colors ${
                reportType === 'incident'
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                  : 'bg-slate-950 text-slate-400 hover:text-slate-200'
              }`}
            >
              Incident Response Case Log
            </button>
          </div>

          {downloadSuccess && (
            <span className="text-emerald-400 text-xs flex items-center space-x-1">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Report Generated & Downloaded</span>
            </span>
          )}
        </div>

        {/* Formatted Report Preview Box */}
        <div className="bg-slate-950 p-5 rounded-xl border border-slate-800 space-y-4 text-slate-300 max-h-[500px] overflow-y-auto">
          {reportType === 'executive' && (
            <div className="space-y-4">
              <div className="border-b border-slate-800 pb-3">
                <h3 className="text-sm font-bold text-slate-100">SOC Threat Intelligence & Incident Executive Brief</h3>
                <span className="text-[11px] text-slate-500">Classification: TLP:AMBER+STRICT • Generated: {new Date().toLocaleDateString()}</span>
              </div>

              <div>
                <h4 className="font-bold text-cyan-400 text-xs uppercase mb-1">Perimeter Threat Posture</h4>
                <p className="text-slate-300 text-xs leading-relaxed">
                  During the observation window, the SOC platform cataloged <strong>{iocs.length}</strong> active indicators of compromise across enterprise network perimeters and endpoint telemetry. 
                  Automated correlation verified that <strong>{correlationRate}%</strong> of incoming raw network and host security alerts intersected directly with malicious command-and-control infrastructure.
                </p>
              </div>

              <div>
                <h4 className="font-bold text-cyan-400 text-xs uppercase mb-1">Active Adversary Attribution</h4>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 mt-2">
                  {threatActors.map(a => (
                    <div key={a.actor_id} className="p-2.5 rounded bg-slate-900 border border-slate-800">
                      <div className="font-bold text-slate-200">{a.actor_name} ({a.country})</div>
                      <div className="text-[10px] text-slate-400 mt-0.5">Targeting: {a.target_sectors.join(', ')}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {reportType === 'threat_intel' && (
            <div className="space-y-3">
              <div className="border-b border-slate-800 pb-2">
                <h3 className="text-sm font-bold text-slate-100">Normalized IOC Threat Intelligence Catalog</h3>
                <span className="text-[11px] text-slate-500">{iocs.length} Total Registered Indicators</span>
              </div>
              <div className="space-y-1.5 font-mono text-[11px]">
                {iocs.map(ioc => (
                  <div key={ioc.ioc_id} className="p-2 bg-slate-900 rounded border border-slate-800 flex items-center justify-between">
                    <div>
                      <span className="text-cyan-300 font-bold">{defangIOC(ioc.ioc_value)}</span>
                      <span className="text-slate-500 ml-2">({ioc.ioc_type} - {ioc.threat_type})</span>
                    </div>
                    <span className="text-rose-400 font-bold">Risk: {ioc.risk_score}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {reportType === 'incident' && (
            <div className="space-y-4">
              <div className="border-b border-slate-800 pb-2">
                <h3 className="text-sm font-bold text-slate-100">Incident Response Case Manifest</h3>
                <span className="text-[11px] text-slate-500">{incidents.length} Recorded Incident Cases</span>
              </div>
              <div className="space-y-3">
                {incidents.map(inc => (
                  <div key={inc.incident_id} className="p-3 bg-slate-900 rounded border border-slate-800 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-200">CASE-#{inc.incident_id}: {inc.title}</span>
                      <span className="text-cyan-400">{inc.status}</span>
                    </div>
                    <p className="text-slate-400 text-[11px]">{inc.description}</p>
                    <div className="text-[10px] text-slate-500 pt-1 border-t border-slate-800/80">
                      Lead: {inc.assigned_to} • Severity: {inc.severity} • Opened: {inc.created_at}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
