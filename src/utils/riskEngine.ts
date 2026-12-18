import { IOC, RiskBreakdown, RiskWeights, Severity } from '../types';

export const DEFAULT_WEIGHTS: RiskWeights = {
  severity: 25,
  confidence: 20,
  assetCriticality: 20,
  frequency: 15,
  mitre: 10,
  historical: 10
};

export interface ScoringContext {
  ioc: IOC;
  assetRole?: 'Domain Controller' | 'Core Database' | 'Internal Server' | 'Workstation' | 'DMZ / Guest';
  recentAlertCount?: number;
  hasActiveCampaign?: boolean;
}

export function calculateExplainableRiskScore(
  context: ScoringContext,
  customWeights?: Partial<RiskWeights>
): RiskBreakdown {
  const weights: RiskWeights = { ...DEFAULT_WEIGHTS, ...(customWeights || {}) };
  const { ioc, assetRole = 'Internal Server', recentAlertCount = 1, hasActiveCampaign = false } = context;

  // 1. Severity Points (Max weights.severity)
  let severityRatio = 0.1;
  if (ioc.severity === 'Critical') severityRatio = 1.0;
  else if (ioc.severity === 'High') severityRatio = 0.75;
  else if (ioc.severity === 'Medium') severityRatio = 0.45;
  else severityRatio = 0.15;

  const severityPoints = Math.round(severityRatio * weights.severity);
  const severityReason = `${ioc.severity} intrinsic threat classification (${severityPoints}/${weights.severity} pts)`;

  // 2. Confidence Points (Max weights.confidence)
  const confidenceRatio = Math.min(Math.max((ioc.confidence || 50) / 100, 0), 1);
  const confidencePoints = Math.round(confidenceRatio * weights.confidence);
  const confidenceReason = `Threat intelligence verification confidence of ${ioc.confidence}% (${confidencePoints}/${weights.confidence} pts)`;

  // 3. Asset Criticality Points (Max weights.assetCriticality)
  let assetRatio = 0.4;
  if (assetRole === 'Domain Controller') assetRatio = 1.0;
  else if (assetRole === 'Core Database') assetRatio = 0.9;
  else if (assetRole === 'Internal Server') assetRatio = 0.7;
  else if (assetRole === 'Workstation') assetRatio = 0.45;
  else assetRatio = 0.25;

  const assetCriticalityPoints = Math.round(assetRatio * weights.assetCriticality);
  const assetReason = `Target asset tier: ${assetRole} (${assetCriticalityPoints}/${weights.assetCriticality} pts)`;

  // 4. Alert Frequency Points (Max weights.frequency)
  let freqRatio = 0.2;
  if (recentAlertCount >= 20) freqRatio = 1.0;
  else if (recentAlertCount >= 10) freqRatio = 0.8;
  else if (recentAlertCount >= 5) freqRatio = 0.55;
  else if (recentAlertCount >= 2) freqRatio = 0.35;
  else freqRatio = 0.15;

  const frequencyPoints = Math.round(freqRatio * weights.frequency);
  const frequencyReason = `Telemetry velocity: ${recentAlertCount} matching events recorded (${frequencyPoints}/${weights.frequency} pts)`;

  // 5. MITRE Technique Impact (Max weights.mitre)
  const mitreCount = (ioc.mitre_ids && ioc.mitre_ids.length) || 0;
  let mitreRatio = 0.2;
  if (mitreCount >= 3) mitreRatio = 1.0;
  else if (mitreCount === 2) mitreRatio = 0.75;
  else if (mitreCount === 1) mitreRatio = 0.5;
  else mitreRatio = 0.1;

  const mitrePoints = Math.round(mitreRatio * weights.mitre);
  const mitreReason = `Associated with ${mitreCount} MITRE ATT&CK technique${mitreCount === 1 ? '' : 's'} (${mitrePoints}/${weights.mitre} pts)`;

  // 6. Historical Activity & Campaign (Max weights.historical)
  let histRatio = 0.2;
  if (hasActiveCampaign || (ioc.threat_actor_ids && ioc.threat_actor_ids.length > 0)) {
    histRatio = 1.0;
  } else if (ioc.status === 'Active') {
    histRatio = 0.6;
  } else {
    histRatio = 0.2;
  }

  const historicalPoints = Math.round(histRatio * weights.historical);
  const historicalReason = hasActiveCampaign || (ioc.threat_actor_ids && ioc.threat_actor_ids.length > 0)
    ? `Linked to recognized threat actor or campaign (${historicalPoints}/${weights.historical} pts)`
    : `Standard historical presence profile (${historicalPoints}/${weights.historical} pts)`;

  const totalScore = Math.min(
    100,
    severityPoints + confidencePoints + assetCriticalityPoints + frequencyPoints + mitrePoints + historicalPoints
  );

  let tier: Severity = 'Low';
  if (totalScore >= 76) tier = 'Critical';
  else if (totalScore >= 51) tier = 'High';
  else if (totalScore >= 26) tier = 'Medium';
  else tier = 'Low';

  return {
    totalScore,
    tier,
    factors: {
      severityPoints,
      severityReason,
      confidencePoints,
      confidenceReason,
      assetCriticalityPoints,
      assetReason,
      frequencyPoints,
      frequencyReason,
      mitrePoints,
      mitreReason,
      historicalPoints,
      historicalReason
    }
  };
}
