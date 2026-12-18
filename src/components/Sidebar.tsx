import React from 'react';
import {
  LayoutDashboard,
  Target,
  Globe2,
  Bug,
  Users2,
  Network,
  BellRing,
  Cpu,
  Gauge,
  FolderGit2,
  Microscope,
  FileText,
  UserCheck,
  FileSpreadsheet,
  Terminal
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';

interface SidebarProps {}

export const Sidebar: React.FC<SidebarProps> = () => {
  const { activeTab, setActiveTab, iocs, alerts, incidents } = useSOC();

  const activeIOCsCount = iocs.filter(i => i.status === 'Active').length;
  const criticalAlertsCount = alerts.filter(a => a.severity === 'Critical').length;
  const openIncidentsCount = incidents.filter(inc => inc.status !== 'Closed').length;

  const navItems = [
    { id: 'dashboard', label: 'Security Posture', icon: LayoutDashboard },
    { id: 'splunk_search', label: 'Log Search (SPL)', icon: Terminal, highlight: true },
    { id: 'iocs', label: 'IOC Management', icon: Target, badge: activeIOCsCount },
    { id: 'threat_intel', label: 'Threat Intelligence', icon: Globe2 },
    { id: 'malware', label: 'Malware Intel', icon: Bug },
    { id: 'threat_actors', label: 'Threat Actors', icon: Users2 },
    { id: 'mitre', label: 'MITRE ATT&CK', icon: Network },
    { id: 'alerts', label: 'Alert Management', icon: BellRing, badge: criticalAlertsCount, badgeColor: 'bg-rose-950 text-rose-300 border border-rose-800/60' },
    { id: 'correlation', label: 'Correlation Engine', icon: Cpu },
    { id: 'risk_engine', label: 'Risk Scoring Engine', icon: Gauge },
    { id: 'incidents', label: 'Incident Management', icon: FolderGit2, badge: openIncidentsCount, badgeColor: 'bg-amber-950 text-amber-300 border border-amber-800/60' },
    { id: 'investigation', label: 'Investigation Workspace', icon: Microscope },
    { id: 'reports', label: 'Reports & Analytics', icon: FileText },
    { id: 'users', label: 'User Management', icon: UserCheck },
    { id: 'audit_logs', label: 'Audit Logs', icon: FileSpreadsheet }
  ];

  return (
    <aside className="w-64 bg-slate-900/95 border-r border-slate-800 flex flex-col justify-between shrink-0 select-none overflow-y-auto">
      {/* Navigation Links */}
      <div className="p-3 space-y-1">
        <div className="px-3 py-1.5 text-[11px] font-medium text-slate-500">
          Operations &amp; Intelligence
        </div>

        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                isActive
                  ? 'bg-emerald-950/70 text-emerald-300 border border-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/60'
              } ${item.highlight && !isActive ? 'border border-emerald-900/40 bg-emerald-950/20 text-emerald-400' : ''}`}
            >
              <div className="flex items-center space-x-2.5 min-w-0">
                <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-emerald-400' : item.highlight ? 'text-emerald-400' : 'text-slate-400'}`} />
                <span className="truncate">{item.label}</span>
              </div>

              {item.badge !== undefined && item.badge > 0 && (
                <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono tabular-nums font-semibold shrink-0 ${
                  item.badgeColor || 'bg-slate-800 text-slate-300'
                }`}>
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Compact Data Schema & Storage Summary */}
      <div className="p-3 border-t border-slate-800/80 text-[11px] font-mono text-slate-500 space-y-1">
        <div className="flex items-center justify-between">
          <span>Indexes</span>
          <span className="text-slate-300 tabular-nums">6 active</span>
        </div>
        <div className="flex items-center justify-between">
          <span>Schema</span>
          <span className="text-slate-300">Relational + SPL</span>
        </div>
      </div>
    </aside>
  );
};
