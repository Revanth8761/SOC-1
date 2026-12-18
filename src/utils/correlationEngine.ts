import { Alert, IOC, Severity, Malware, ThreatActor, MitreTechnique } from '../types';
import { normalizeIOC } from './normalizer';
import { calculateExplainableRiskScore } from './riskEngine';

export interface CorrelationInput {
  source: 'Zeek' | 'Wazuh' | 'Syslog' | 'CSV' | 'Manual';
  rawLog: string;
  sourceIp?: string;
  destinationIp?: string;
  hostname?: string;
  extractedIndicator?: string;
  assetRole?: 'Domain Controller' | 'Core Database' | 'Internal Server' | 'Workstation' | 'DMZ / Guest';
}

export interface CorrelationResult {
  matched: boolean;
  ioc?: IOC;
  normalizedIndicator?: string;
  riskScore?: number;
  calculatedSeverity?: Severity;
  alert?: Partial<Alert>;
  message: string;
  stepTrace: string[];
}

export const SAMPLE_LOG_FEED = `{"ts":1710928800.12,"uid":"CH97u11A","id.orig_h":"192.168.10.45","id.orig_p":49152,"id.resp_h":"185.220.101.5","id.resp_p":443,"proto":"tcp","service":"ssl","orig_bytes":1420,"resp_bytes":5890,"conn_state":"SF"}
timestamp="2026-09-20T14:22:10Z" agent.id="004" agent.name="fin-srv-01" rule.id="100234" rule.description="Malicious domain query observed" data.dns.query="apt-update-cloud.top" data.srcip="192.168.20.15"
EDR_ALERT host="eng-workstation-09" file="svchost_updater.exe" sha256="44d88612fea8a8f36de82e1278abb02f" action="BLOCKED" threat="Cobalt Strike Beacon Dropper"`;

export function runCorrelation(
  input: CorrelationInput,
  iocs: IOC[]
): CorrelationResult {
  const stepTrace: string[] = [];
  stepTrace.push(`[Step 1: Ingestion] Received raw log from source: ${input.source}`);

  // Candidate extraction
  let candidate = input.extractedIndicator;
  if (!candidate) {
    if (input.destinationIp) {
      candidate = input.destinationIp;
    } else if (input.sourceIp) {
      candidate = input.sourceIp;
    } else {
      // Try to parse from rawLog using regex
      const ipMatch = input.rawLog.match(/\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/);
      const hashMatch = input.rawLog.match(/\b[a-fA-F0-9]{64}\b/) || input.rawLog.match(/\b[a-fA-F0-9]{32}\b/);
      const domainMatch = input.rawLog.match(/\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b/);

      if (hashMatch) candidate = hashMatch[0];
      else if (ipMatch) candidate = ipMatch[0];
      else if (domainMatch) candidate = domainMatch[0];
    }
  }

  if (!candidate) {
    stepTrace.push(`[Step 2: Extraction] Failed to extract any valid IP, domain, URL, or hash candidate.`);
    return {
      matched: false,
      message: 'No candidate IOC found in log stream.',
      stepTrace
    };
  }

  stepTrace.push(`[Step 2: Extraction] Candidate extracted: "${candidate}"`);

  // Normalize
  const norm = normalizeIOC(candidate);
  if (!norm.isValid) {
    stepTrace.push(`[Step 3: Normalization] Validation error: ${norm.error || 'Unknown'}`);
    return {
      matched: false,
      normalizedIndicator: candidate,
      message: `Invalid indicator format: ${norm.error}`,
      stepTrace
    };
  }

  const normalizedVal = norm.normalizedValue;
  stepTrace.push(`[Step 3: Normalization] Normalized candidate as ${norm.type}: "${normalizedVal}"`);

  // Search IOC Database
  stepTrace.push(`[Step 4: Database Search] Querying active IOC repository index for "${normalizedVal}"`);
  const matchedIOC = iocs.find(
    (i) => i.ioc_value.toLowerCase() === normalizedVal.toLowerCase() ||
           (i.ioc_type === 'URL' && i.ioc_value.includes(normalizedVal))
  );

  if (!matchedIOC) {
    stepTrace.push(`[Step 5: Match Result] NO MATCH found in IOC database. Normal network telemetry recorded.`);
    return {
      matched: false,
      normalizedIndicator: normalizedVal,
      message: 'No matching malicious indicator in local threat database.',
      stepTrace
    };
  }

  stepTrace.push(`[Step 5: Match Result] ⚠️ MATCH CONFIRMED! Matched IOC ID #${matchedIOC.ioc_id} (${matchedIOC.ioc_type})`);
  stepTrace.push(`[Step 6: Threat Context] Threat Type: ${matchedIOC.threat_type} | Confidence: ${matchedIOC.confidence}% | Status: ${matchedIOC.status}`);

  // Risk Scoring
  const riskResult = calculateExplainableRiskScore({
    ioc: matchedIOC,
    assetRole: input.assetRole || 'Workstation',
    recentAlertCount: 1,
    hasActiveCampaign: true
  });

  stepTrace.push(`[Step 7: Risk Calculation] Calculated Risk Score: ${riskResult.totalScore}/100 (${riskResult.tier})`);
  stepTrace.push(`[Step 8: Alert Synthesis] Generating correlated ${riskResult.tier} security alert.`);

  const generatedAlert: Partial<Alert> = {
    ioc_id: matchedIOC.ioc_id,
    source: input.source,
    alert_type: `Correlated ${matchedIOC.threat_type} Detection`,
    description: `Known malicious IOC "${matchedIOC.ioc_value}" detected in ${input.source} network activity. Associated with ${matchedIOC.threat_type}.`,
    severity: riskResult.tier,
    source_ip: input.sourceIp || '192.168.10.45',
    destination_ip: input.destinationIp || (matchedIOC.ioc_type === 'IPv4' ? matchedIOC.ioc_value : undefined),
    hostname: input.hostname || 'workstation-corp-01',
    timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
    status: 'Correlated',
    raw_log: input.rawLog
  };

  return {
    matched: true,
    ioc: matchedIOC,
    normalizedIndicator: normalizedVal,
    riskScore: riskResult.totalScore,
    calculatedSeverity: riskResult.tier,
    alert: generatedAlert,
    message: `KNOWN MALICIOUS IOC DETECTED: ${matchedIOC.ioc_value} (${matchedIOC.threat_type})`,
    stepTrace
  };
}

export function runCorrelationPipeline(
  logStream: string,
  iocs: IOC[],
  malware: Malware[],
  threatActors: ThreatActor[],
  mitreTechniques: MitreTechnique[]
) {
  const lines = logStream.split('\n').filter(l => l.trim().length > 0);
  const results: any[] = [];

  lines.forEach(line => {
    // Check all indicators
    iocs.forEach(ioc => {
      const target = ioc.ioc_value.toLowerCase();
      if (line.toLowerCase().includes(target)) {
        // Extract endpoints
        const ipMatch = line.match(/\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g);
        const hostMatch = line.match(/host="([^"]+)"|agent\.name="([^"]+)"/);

        const source = line.includes('conn_state') ? 'Zeek' : line.includes('rule.id') ? 'Wazuh' : 'Syslog';
        const hostname = hostMatch ? hostMatch[1] || hostMatch[2] : 'internal-endpoint';

        const linkedMalware = malware.filter(m => ioc.malware_ids?.includes(m.malware_id));
        const linkedActors = threatActors.filter(a => ioc.threat_actor_ids?.includes(a.actor_id));
        const linkedMitre = mitreTechniques.filter(mt => ioc.mitre_ids?.includes(mt.technique_id));

        results.push({
          rawLogLine: line,
          indicator: ioc.ioc_value,
          iocType: ioc.ioc_type,
          matchedIOC: ioc,
          source,
          riskScore: ioc.risk_score,
          extractedEndpoint: {
            src: ipMatch && ipMatch[0] ? ipMatch[0] : '192.168.10.45',
            dst: ioc.ioc_type === 'IPv4' ? ioc.ioc_value : (ipMatch && ipMatch[1] ? ipMatch[1] : '185.220.101.5'),
            hostname
          },
          enrichment: {
            malwareNames: linkedMalware.map(m => m.malware_name),
            actorNames: linkedActors.map(a => a.actor_name),
            mitreTechniques: linkedMitre.map(mt => mt.technique_id)
          }
        });
      }
    });
  });

  return results;
}
