import React, { useState } from 'react';
import {
  Gauge,
  Sliders,
  CheckCircle,
  HelpCircle,
  ShieldAlert,
  Calculator,
  ArrowRight
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { calculateExplainableRiskScore } from '../utils/riskEngine';
import { Severity } from '../types';

export const RiskEngineView: React.FC = () => {
  const { iocs } = useSOC();

  // Selected IOC or Manual Test Simulation
  const [selectedIOCId, setSelectedIOCId] = useState<number>(iocs[0]?.ioc_id || 1);
  const selectedIOC = iocs.find(i => i.ioc_id === selectedIOCId) || iocs[0];

  // Simulation variables
  const [simSeverity, setSimSeverity] = useState<Severity>(selectedIOC?.severity || 'High');
  const [simConfidence, setSimConfidence] = useState<number>(selectedIOC?.confidence || 85);
  const [simAssetRole, setSimAssetRole] = useState<'Domain Controller' | 'Core Database' | 'Internal Server' | 'Workstation' | 'DMZ / Guest'>('Core Database');
  const [simAlertCount, setSimAlertCount] = useState<number>(3);
  const [simHasCampaign, setSimHasCampaign] = useState<boolean>(true);

  // Temporary IOC mock for calculator
  const mockIOC = {
    ...selectedIOC,
    severity: simSeverity,
    confidence: simConfidence,
    threat_actor_ids: simHasCampaign ? [1] : [],
    mitre_ids: selectedIOC?.mitre_ids || ['T1071']
  };

  const riskResult = calculateExplainableRiskScore({
    ioc: mockIOC,
    assetRole: simAssetRole,
    recentAlertCount: simAlertCount,
    hasActiveCampaign: simHasCampaign
  });

  const factorItems = [
    { name: 'Base Indicator Severity', description: riskResult.factors.severityReason, points: riskResult.factors.severityPoints, maxPoints: 25 },
    { name: 'Telemetry Confidence', description: riskResult.factors.confidenceReason, points: riskResult.factors.confidencePoints, maxPoints: 20 },
    { name: 'Target Asset Criticality', description: riskResult.factors.assetReason, points: riskResult.factors.assetCriticalityPoints, maxPoints: 20 },
    { name: 'Observation Frequency', description: riskResult.factors.frequencyReason, points: riskResult.factors.frequencyPoints, maxPoints: 15 },
    { name: 'MITRE ATT&CK Impact', description: riskResult.factors.mitreReason, points: riskResult.factors.mitrePoints, maxPoints: 10 },
    { name: 'Threat Actor / APT Context', description: riskResult.factors.historicalReason, points: riskResult.factors.historicalPoints, maxPoints: 10 },
  ];

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>Explainable Threat Risk Scoring Engine (0 - 100)</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 9
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Mathematical scoring matrix combining severity weights, confidence ratios, asset tier multipliers, and threat actor campaign activity.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 font-mono text-xs">
        {/* Controls Column */}
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center space-x-2 border-b border-slate-800 pb-3">
            <Sliders className="w-4 h-4 text-cyan-400" />
            <span>Interactive Simulator Controls</span>
          </h2>

          {/* Quick Select IOC */}
          <div>
            <label className="block text-slate-400 mb-1">Preset Indicator from Database</label>
            <select
              value={selectedIOCId}
              onChange={(e) => {
                const id = Number(e.target.value);
                setSelectedIOCId(id);
                const ioc = iocs.find(i => i.ioc_id === id);
                if (ioc) {
                  setSimSeverity(ioc.severity);
                  setSimConfidence(ioc.confidence);
                }
              }}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
            >
              {iocs.map(ioc => (
                <option key={ioc.ioc_id} value={ioc.ioc_id}>
                  #{ioc.ioc_id} - {ioc.ioc_value} ({ioc.severity})
                </option>
              ))}
            </select>
          </div>

          {/* Severity */}
          <div>
            <label className="block text-slate-400 mb-1">Threat Base Severity</label>
            <select
              value={simSeverity}
              onChange={(e) => setSimSeverity(e.target.value as Severity)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
            >
              <option value="Critical">Critical (Weight: 40 pts)</option>
              <option value="High">High (Weight: 30 pts)</option>
              <option value="Medium">Medium (Weight: 20 pts)</option>
              <option value="Low">Low (Weight: 10 pts)</option>
            </select>
          </div>

          {/* Source Confidence */}
          <div>
            <div className="flex justify-between text-slate-400 mb-1">
              <span>Source Confidence</span>
              <span className="text-cyan-400 font-bold">{simConfidence}%</span>
            </div>
            <input
              type="range"
              min="0"
              max="100"
              value={simConfidence}
              onChange={(e) => setSimConfidence(Number(e.target.value))}
              className="w-full accent-cyan-500"
            />
            <span className="text-[10px] text-slate-500">Weight: 25% factor (Score × 0.25)</span>
          </div>

          {/* Asset Role */}
          <div>
            <label className="block text-slate-400 mb-1">Target Asset Criticality Tier</label>
            <select
              value={simAssetRole}
              onChange={(e) => setSimAssetRole(e.target.value as any)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2 text-slate-200"
            >
              <option value="Domain Controller">Domain Controller (+20 pts)</option>
              <option value="Critical Database">Critical Database / Core ERP (+18 pts)</option>
              <option value="Internal Server">Internal Server / App Tier (+12 pts)</option>
              <option value="Workstation">User Workstation / Laptop (+8 pts)</option>
              <option value="DMZ / Perimeter">DMZ / Edge Perimeter (+5 pts)</option>
            </select>
          </div>

          {/* Alert Frequency */}
          <div>
            <div className="flex justify-between text-slate-400 mb-1">
              <span>Observed Sighting Frequency</span>
              <span className="text-cyan-400 font-bold">{simAlertCount} Events</span>
            </div>
            <input
              type="range"
              min="1"
              max="10"
              value={simAlertCount}
              onChange={(e) => setSimAlertCount(Number(e.target.value))}
              className="w-full accent-cyan-500"
            />
            <span className="text-[10px] text-slate-500">Scaled multiplier (up to 15 pts)</span>
          </div>

          {/* Threat Actor Campaign */}
          <div className="pt-2 border-t border-slate-800">
            <label className="flex items-center space-x-2 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={simHasCampaign}
                onChange={(e) => setSimHasCampaign(e.target.checked)}
                className="accent-cyan-500"
              />
              <span>Active Threat Actor Campaign (+10 pts)</span>
            </label>
          </div>
        </div>

        {/* Score Breakdown Display */}
        <div className="lg:col-span-2 space-y-5">
          {/* Main Total Score Banner */}
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <span className="text-xs text-slate-400 uppercase tracking-wider block">
                Aggregated Composite Risk Score
              </span>
              <div className="flex items-baseline space-x-2 mt-1">
                <span className={`text-4xl font-bold font-mono ${
                  riskResult.totalScore >= 76 ? 'text-rose-400' :
                  riskResult.totalScore >= 51 ? 'text-amber-400' :
                  'text-emerald-400'
                }`}>
                  {riskResult.totalScore}
                </span>
                <span className="text-slate-500 text-sm">/ 100 Max</span>
              </div>
            </div>

            <div className="flex items-center space-x-2">
              <span className={`px-3 py-1.5 rounded-lg text-xs font-bold ${
                riskResult.totalScore >= 76 ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                riskResult.totalScore >= 51 ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                'bg-emerald-950 text-emerald-300 border border-emerald-800'
              }`}>
                Tier: {riskResult.tier}
              </span>
            </div>
          </div>

          {/* Mathematical Factor Attribution Grid */}
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider border-b border-slate-800 pb-2">
              Explainable Mathematical Attribution Formula
            </h3>

            <div className="space-y-3">
              {factorItems.map((factor, idx) => (
                <div key={idx} className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex items-center justify-between">
                  <div className="space-y-0.5">
                    <div className="text-slate-200 font-bold">{factor.name}</div>
                    <div className="text-[11px] text-slate-400">{factor.description}</div>
                  </div>
                  <div className="text-right pl-4">
                    <span className="text-sm font-bold text-cyan-400">+{factor.points}</span>
                    <span className="text-[10px] text-slate-500 block">/ {factor.maxPoints} pts</span>
                  </div>
                </div>
              ))}
            </div>

            <div className="pt-3 border-t border-slate-800 flex items-center justify-between text-slate-400 text-xs">
              <span>Risk Scoring Formula Algorithm:</span>
              <code className="text-cyan-300 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                Score = Clamp(BaseSeverity + (Confidence × 0.25) + AssetTier + Freq + APT + MITRE, 0, 100)
              </code>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
