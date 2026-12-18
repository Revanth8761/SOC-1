import React, { useState, useEffect } from 'react';
import { 
  ShieldAlert, 
  Search, 
  Terminal, 
  FileCode2, 
  Database, 
  UserCheck, 
  Zap, 
  Clock, 
  Radio
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { UserRole } from '../types';

interface NavbarProps {
  onOpenPythonCode: () => void;
  onOpenSQLConsole: () => void;
  onOpenCorrelationModal: () => void;
}

export const Navbar: React.FC<NavbarProps> = ({
  onOpenPythonCode,
  onOpenSQLConsole,
  onOpenCorrelationModal
}) => {
  const { 
    currentUser, 
    setCurrentUser, 
    users, 
    iocs, 
    setSelectedIOCId, 
    setActiveTab,
    globalSearch,
    setGlobalSearch
  } = useSOC();

  const [time, setTime] = useState<string>('');
  const [searchDropdown, setSearchDropdown] = useState<boolean>(false);

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setTime(now.toUTCString().replace('GMT', 'UTC'));
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  const filteredQuickIOCs = globalSearch.trim()
    ? iocs.filter(i => 
        i.ioc_value.toLowerCase().includes(globalSearch.toLowerCase()) ||
        i.threat_type.toLowerCase().includes(globalSearch.toLowerCase()) ||
        i.ioc_type.toLowerCase().includes(globalSearch.toLowerCase())
      ).slice(0, 5)
    : [];

  const handleSelectSearchResult = (iocId: number) => {
    setSelectedIOCId(iocId);
    setActiveTab('investigation');
    setSearchDropdown(false);
    setGlobalSearch('');
  };

  return (
    <header className="h-16 bg-slate-900 border-b border-slate-800 px-4 flex items-center justify-between z-30 sticky top-0">
      {/* Brand & Threat Level */}
      <div className="flex items-center space-x-4">
        <div className="flex items-center space-x-2.5">
          <div className="w-10 h-10 rounded-lg bg-cyan-950 border border-cyan-500/40 flex items-center justify-center text-cyan-400 shadow-lg shadow-cyan-950/50">
            <ShieldAlert className="w-6 h-6 animate-pulse" />
          </div>
          <div>
            <div className="flex items-center space-x-2">
              <span className="font-mono font-bold text-base tracking-wider text-slate-100">
                DEFENDER-SOC
              </span>
              <span className="px-2 py-0.5 text-[10px] font-mono uppercase rounded bg-rose-950/80 text-rose-400 border border-rose-800/80 flex items-center space-x-1">
                <span className="w-1.5 h-1.5 rounded-full bg-rose-500 animate-ping mr-1 inline-block" />
                DEFCON 2 • ELEVATED
              </span>
            </div>
            <span className="text-xs text-slate-400 hidden sm:inline-block">
              Threat Intelligence & IOC Correlation Engine
            </span>
          </div>
        </div>
      </div>

      {/* Global IOC Search Bar */}
      <div className="relative w-72 md:w-96 hidden md:block">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Quick search IOC (IP, domain, hash, actor)..."
            value={globalSearch}
            onChange={(e) => {
              setGlobalSearch(e.target.value);
              setSearchDropdown(true);
            }}
            onFocus={() => setSearchDropdown(true)}
            className="w-full bg-slate-950/80 border border-slate-700/80 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500/30 transition-all font-mono"
          />
        </div>

        {searchDropdown && filteredQuickIOCs.length > 0 && (
          <div className="absolute top-full mt-1.5 w-full bg-slate-900 border border-slate-700 rounded-lg shadow-2xl z-50 overflow-hidden py-1">
            <div className="px-3 py-1 text-[10px] font-mono text-slate-400 uppercase tracking-wider border-b border-slate-800">
              Matching Indicators
            </div>
            {filteredQuickIOCs.map((ioc) => (
              <button
                key={ioc.ioc_id}
                onClick={() => handleSelectSearchResult(ioc.ioc_id)}
                className="w-full text-left px-3 py-2 hover:bg-slate-800 flex items-center justify-between text-xs transition-colors group"
              >
                <div className="flex flex-col">
                  <span className="font-mono text-slate-200 group-hover:text-cyan-400 transition-colors">
                    {ioc.ioc_value}
                  </span>
                  <span className="text-[10px] text-slate-400">
                    {ioc.ioc_type} • {ioc.threat_type}
                  </span>
                </div>
                <div className="flex items-center space-x-2">
                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                    ioc.severity === 'Critical' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                    ioc.severity === 'High' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                    'bg-slate-800 text-slate-300'
                  }`}>
                    {ioc.severity}
                  </span>
                  <span className="text-[10px] font-mono text-cyan-400">
                    Score: {ioc.risk_score}
                  </span>
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Actions & Utilities */}
      <div className="flex items-center space-x-2.5">
        {/* Run Correlation Simulator */}
        <button
          onClick={onOpenCorrelationModal}
          className="px-2.5 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-400 border border-cyan-500/40 text-xs font-mono flex items-center space-x-1.5 transition-all shadow-sm"
          title="Run IOC Ingestion & Correlation Engine"
        >
          <Zap className="w-3.5 h-3.5 text-cyan-400 fill-cyan-400/20" />
          <span className="hidden sm:inline">Correlate Log</span>
        </button>

        {/* Python Source Code Modal */}
        <button
          onClick={onOpenPythonCode}
          className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-xs font-mono flex items-center space-x-1.5 transition-all"
          title="Inspect and export Python/PyQt6 source code & schema"
        >
          <FileCode2 className="w-3.5 h-3.5 text-emerald-400" />
          <span className="hidden lg:inline">Python/PyQt6 App</span>
        </button>

        {/* SQL Console Modal */}
        <button
          onClick={onOpenSQLConsole}
          className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-xs transition-all"
          title="Open Relational SQL Studio"
        >
          <Database className="w-4 h-4 text-amber-400" />
        </button>

        {/* User Role Switcher */}
        <div className="flex items-center pl-2 border-l border-slate-800 space-x-2">
          <div className="text-right hidden sm:block">
            <div className="text-xs font-medium text-slate-200 flex items-center justify-end space-x-1">
              <span>{currentUser.full_name.split(' ')[0]}</span>
              <span className={`text-[10px] px-1.5 py-0.2 rounded font-mono uppercase ${
                currentUser.role === 'ADMIN' ? 'bg-purple-950 text-purple-300 border border-purple-800' :
                currentUser.role === 'SOC_ANALYST' ? 'bg-cyan-950 text-cyan-300 border border-cyan-800' :
                'bg-slate-800 text-slate-400'
              }`}>
                {currentUser.role}
              </span>
            </div>
            <div className="text-[10px] font-mono text-slate-500 flex items-center justify-end space-x-1">
              <Clock className="w-2.5 h-2.5" />
              <span>{time.split(' ').slice(4, 5).join('')} UTC</span>
            </div>
          </div>

          <select
            value={currentUser.user_id}
            onChange={(e) => {
              const u = users.find(usr => usr.user_id === Number(e.target.value));
              if (u) setCurrentUser(u);
            }}
            className="bg-slate-950 border border-slate-700 text-slate-200 text-xs rounded-lg p-1 font-mono focus:outline-none focus:border-cyan-500"
            title="Switch User Role (RBAC Simulation)"
          >
            {users.map(u => (
              <option key={u.user_id} value={u.user_id}>
                {u.role} ({u.username})
              </option>
            ))}
          </select>
        </div>
      </div>
    </header>
  );
};
