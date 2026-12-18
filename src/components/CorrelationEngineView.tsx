import React, { useState } from 'react';
import {
  Cpu,
  Play,
  CheckCircle2,
  AlertTriangle,
  Flame,
  ArrowRight,
  Database,
  FileCode2,
  RefreshCw,
  Sparkles,
  Zap,
  ShieldCheck
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { runCorrelationPipeline, SAMPLE_LOG_FEED } from '../utils/correlationEngine';
import { defangIOC } from '../utils/normalizer';

export const CorrelationEngineView: React.FC = () => {
  const { iocs, malware, threatActors, mitreTechniques, addAlert, setSelectedIOCId, setActiveTab } = useSOC();
  const [logInput, setLogInput] = useState(SAMPLE_LOG_FEED);
  const [isProcessing, setIsProcessing] = useState(false);
  const [correlationResults, setCorrelationResults] = useState<any[] | null>(null);
  const [ingestionStatus, setIngestionStatus] = useState<string | null>(null);

  const handleRunCorrelation = () => {
    setIsProcessing(true);
    setIngestionStatus(null);

    setTimeout(() => {
      const results = runCorrelationPipeline(logInput, iocs, malware, threatActors, mitreTechniques);
      setCorrelationResults(results);
      setIsProcessing(false);
    }, 400);
  };

  const handleCommitAlertsToDB = () => {
    if (!correlationResults || correlationResults.length === 0) return;

    let addedCount = 0;
    correlationResults.forEach(res => {
      addAlert({
        ioc_id: res.matchedIOC.ioc_id,
        incident_id: null,
        source: res.source,
        alert_type: `Correlated ${res.matchedIOC.threat_type}`,
        description: `Correlated detection: Indicator [${res.indicator}] matched threat profile with risk score ${res.riskScore}/100.`,
        severity: res.riskScore >= 76 ? 'Critical' : res.riskScore >= 51 ? 'High' : 'Medium',
        source_ip: res.extractedEndpoint.src,
        destination_ip: res.extractedEndpoint.dst,
        hostname: res.extractedEndpoint.hostname,
        status: 'Correlated',
        raw_log: res.rawLogLine
      });
      addedCount++;
    });

    setIngestionStatus(`Successfully ingested ${addedCount} correlated security alerts into the database!`);
  };

  const handleInspectIOC = (iocId: number) => {
    setSelectedIOCId(iocId);
    setActiveTab('investigation');
  };

  const loadSampleZeek = () => {
    setLogInput(`{"ts":1710928800.12,"uid":"CH97u11A","id.orig_h":"192.168.10.45","id.orig_p":49152,"id.resp_h":"185.220.101.5","id.resp_p":443,"proto":"tcp","service":"ssl","orig_bytes":1420,"resp_bytes":5890,"conn_state":"SF"}`);
  };

  const loadSampleWazuh = () => {
    setLogInput(`timestamp="2026-09-20T14:22:10Z" agent.id="004" agent.name="fin-srv-01" rule.id="100234" rule.description="Malicious domain query observed" data.dns.query="apt-update-cloud.top" data.srcip="192.168.20.15"`);
  };

  const loadSampleHash = () => {
    setLogInput(`EDR_ALERT host="eng-workstation-09" file="svchost_updater.exe" sha256="44d88612fea8a8f36de82e1278abb02f" action="BLOCKED" threat="Cobalt Strike Beacon Dropper"`);
  };

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>Automated IOC Correlation & Detection Engine</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 8
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Deterministic matching pipeline: Log ingestion → Regex extraction → Normalization → DB IOC matching → Context synthesis.
          </p>
        </div>
      </div>

      {/* Pipeline Architecture Visualizer */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 font-mono text-xs">
        <div className="flex items-center justify-between border-b border-slate-800 pb-2 mb-3">
          <span className="text-[11px] text-slate-400 font-bold uppercase tracking-wider flex items-center space-x-1.5">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            <span>Multi-Stage Correlation Pipeline Architecture</span>
          </span>
          <span className="text-[10px] text-cyan-400">Deterministic O(N) Hash Indexing</span>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-6 gap-2">
          {[
            { step: '1. Ingest', desc: 'Raw telemetry stream', color: 'border-slate-700 bg-slate-950' },
            { step: '2. Regex Extract', desc: 'IP, FQDN, Hash, URL', color: 'border-slate-700 bg-slate-950' },
            { step: '3. Normalize', desc: 'Defang & Canonicalize', color: 'border-slate-700 bg-slate-950' },
            { step: '4. DB Match', desc: 'SQL exact index join', color: 'border-cyan-800/80 bg-cyan-950/30' },
            { step: '5. Risk Calc', desc: '0-100 explainable score', color: 'border-amber-800/80 bg-amber-950/30' },
            { step: '6. Synthesize', desc: 'Create correlated alert', color: 'border-rose-800/80 bg-rose-950/30' }
          ].map((st, i) => (
            <div key={i} className={`p-2.5 rounded-lg border ${st.color} flex flex-col justify-between`}>
              <div className="font-bold text-slate-200">{st.step}</div>
              <div className="text-[10px] text-slate-400 mt-1">{st.desc}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Raw Log Input Console */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h2 className="font-bold text-slate-200 flex items-center space-x-2">
            <FileCode2 className="w-4 h-4 text-cyan-400" />
            <span>Log Telemetry Stream Buffer</span>
          </h2>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] text-slate-500 mr-1">Sample Templates:</span>
            <button
              onClick={loadSampleZeek}
              className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-[10px] border border-slate-700"
            >
              Zeek conn.log
            </button>
            <button
              onClick={loadSampleWazuh}
              className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-[10px] border border-slate-700"
            >
              Wazuh HIDS
            </button>
            <button
              onClick={loadSampleHash}
              className="px-2 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-[10px] border border-slate-700"
            >
              EDR Hash
            </button>
          </div>
        </div>

        <textarea
          rows={6}
          value={logInput}
          onChange={(e) => setLogInput(e.target.value)}
          placeholder="Paste raw log lines here..."
          className="w-full bg-slate-950 border border-slate-700 rounded-lg p-3 text-cyan-300 font-mono text-xs focus:outline-none focus:border-cyan-500 leading-relaxed"
        />

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
          <div className="text-[11px] text-slate-400">
            Scanning against <strong className="text-cyan-400">{iocs.length}</strong> active indicators in database.
          </div>

          <button
            onClick={handleRunCorrelation}
            disabled={isProcessing || !logInput.trim()}
            className="px-5 py-2.5 bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 text-slate-950 disabled:text-slate-500 font-bold rounded-lg transition-colors flex items-center justify-center space-x-2 shadow-sm"
          >
            {isProcessing ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                <span>Executing Pipeline...</span>
              </>
            ) : (
              <>
                <Play className="w-4 h-4 fill-slate-950" />
                <span>Run Correlation Pipeline</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Results Section */}
      {correlationResults && (
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-slate-800 pb-3 gap-2">
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center space-x-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>Correlation Analysis Report</span>
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Identified <strong className="text-rose-400">{correlationResults.length}</strong> confirmed malicious IOC matches in the ingested stream.
              </p>
            </div>

            {correlationResults.length > 0 && (
              <button
                onClick={handleCommitAlertsToDB}
                className="px-4 py-2 bg-rose-600 hover:bg-rose-500 text-slate-100 font-bold rounded-lg transition-colors flex items-center space-x-1.5 shadow-sm"
              >
                <Zap className="w-3.5 h-3.5" />
                <span>Commit {correlationResults.length} Alerts to Database</span>
              </button>
            )}
          </div>

          {ingestionStatus && (
            <div className="p-3 rounded-lg bg-emerald-950/60 border border-emerald-800 text-emerald-300 text-xs flex items-center space-x-2">
              <CheckCircle2 className="w-4 h-4" />
              <span>{ingestionStatus}</span>
            </div>
          )}

          {correlationResults.length === 0 ? (
            <div className="p-8 text-center text-slate-500">
              No matching indicators of compromise found in the supplied log stream.
            </div>
          ) : (
            <div className="space-y-3">
              {correlationResults.map((match, idx) => (
                <div key={idx} className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800/80 pb-2">
                    <div className="flex items-center space-x-2">
                      <span className="w-2 h-2 rounded-full bg-rose-500 animate-pulse" />
                      <span className="font-bold text-slate-100 text-xs">Match #{idx + 1}:</span>
                      <span className="text-rose-400 font-bold text-xs">{defangIOC(match.indicator)}</span>
                      <span className="text-[10px] px-1.5 py-0.2 rounded bg-slate-800 text-slate-300">
                        {match.iocType}
                      </span>
                    </div>

                    <div className="flex items-center space-x-2">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950 text-rose-300 border border-rose-800">
                        Risk Score: {match.riskScore} / 100
                      </span>
                      <button
                        onClick={() => handleInspectIOC(match.matchedIOC.ioc_id)}
                        className="px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 text-[11px] hover:bg-cyan-900"
                      >
                        Inspect Dossier
                      </button>
                    </div>
                  </div>

                  {/* Context enrichment tags */}
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px]">
                    <div className="bg-slate-900 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 uppercase text-[10px] block mb-1">Threat Classification</span>
                      <span className="text-slate-200 font-bold">{match.matchedIOC.threat_type}</span>
                    </div>

                    <div className="bg-slate-900 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 uppercase text-[10px] block mb-1">Associated Malware</span>
                      <span className="text-purple-300 font-bold">
                        {match.enrichment.malwareNames.join(', ') || 'None Recorded'}
                      </span>
                    </div>

                    <div className="bg-slate-900 p-2.5 rounded border border-slate-800">
                      <span className="text-slate-500 uppercase text-[10px] block mb-1">Attributed Actor</span>
                      <span className="text-cyan-300 font-bold">
                        {match.enrichment.actorNames.join(', ') || 'Unattributed'}
                      </span>
                    </div>
                  </div>

                  {/* Matched Log Line */}
                  <div>
                    <span className="text-[10px] text-slate-500 uppercase block mb-1">Raw Matched Stream Record</span>
                    <div className="bg-slate-900 p-2 rounded text-[10px] text-slate-400 font-mono truncate">
                      {match.rawLogLine}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
