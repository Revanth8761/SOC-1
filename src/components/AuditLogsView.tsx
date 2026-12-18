import React, { useState } from 'react';
import {
  FileSpreadsheet,
  Search,
  Download,
  Filter,
  ShieldAlert,
  Clock,
  User,
  Activity
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';

export const AuditLogsView: React.FC = () => {
  const { auditLogs } = useSOC();
  const [searchTerm, setSearchTerm] = useState('');
  const [filterAction, setFilterAction] = useState('ALL');

  const filteredLogs = auditLogs.filter(log => {
    if (searchTerm) {
      const term = searchTerm.toLowerCase();
      const matchUser = log.username.toLowerCase().includes(term);
      const matchAction = log.action.toLowerCase().includes(term);
      const matchDetails = (log.details || '').toLowerCase().includes(term);
      if (!matchUser && !matchAction && !matchDetails) return false;
    }

    if (filterAction !== 'ALL' && log.action !== filterAction) return false;
    return true;
  });

  const handleExportLogs = () => {
    const csvContent = [
      'Log ID,Timestamp,Username,Action,Entity Type,Entity ID,Details,IP Address',
      ...auditLogs.map(l => `"${l.log_id}","${l.timestamp}","${l.username}","${l.action}","${l.object_type || l.entity_type || ''}","${l.object_id || l.entity_id || ''}","${(l.details || '').replace(/"/g, '""')}","${l.ip_address}"`)
    ].join('\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `soc_audit_trail_${new Date().toISOString().split('T')[0]}.csv`;
    link.click();
  };

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>Security Operations Audit Trail & Compliance Log</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 14
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Immutable, sequential ledger tracking every analyst action, IOC creation, alert escalation, and configuration change.
          </p>
        </div>

        <button
          onClick={handleExportLogs}
          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono flex items-center space-x-1.5 transition-colors border border-slate-700"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Export Audit Trail (CSV)</span>
        </button>
      </div>

      {/* Filter Bar */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-4 flex flex-col sm:flex-row gap-3 items-center justify-between">
        <div className="relative flex-1 w-full">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search audit trail by user, action, indicator or detail..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex items-center space-x-2 w-full sm:w-auto">
          <select
            value={filterAction}
            onChange={(e) => setFilterAction(e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 w-full sm:w-auto"
          >
            <option value="ALL">All Actions</option>
            <option value="IOC_CREATE">IOC_CREATE</option>
            <option value="IOC_UPDATE">IOC_UPDATE</option>
            <option value="IOC_ARCHIVE">IOC_ARCHIVE</option>
            <option value="ALERT_ESCALATED">ALERT_ESCALATED</option>
            <option value="INCIDENT_STATUS_UPDATE">INCIDENT_STATUS_UPDATE</option>
            <option value="CORRELATION_PIPELINE_RUN">CORRELATION_PIPELINE_RUN</option>
            <option value="USER_CREATED">USER_CREATED</option>
          </select>
        </div>
      </div>

      {/* Audit Log Table */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-4">Log ID</th>
                <th className="py-2.5 px-3">Timestamp (UTC)</th>
                <th className="py-2.5 px-3">User</th>
                <th className="py-2.5 px-3">Action</th>
                <th className="py-2.5 px-3">Entity Type</th>
                <th className="py-2.5 px-3">Entity ID</th>
                <th className="py-2.5 px-4">Audit Details</th>
                <th className="py-2.5 px-4 text-right">Client IP</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {filteredLogs.map((log) => (
                <tr key={log.log_id} className="hover:bg-slate-800/50 transition-colors">
                  <td className="py-2.5 px-4 text-slate-500">#{log.log_id}</td>
                  <td className="py-2.5 px-3 text-slate-400 text-[11px]">{log.timestamp}</td>
                  <td className="py-2.5 px-3 font-bold text-cyan-300">{log.username}</td>
                  <td className="py-2.5 px-3">
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-200 text-[10px] font-bold">
                      {log.action}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-400">{log.object_type || log.entity_type}</td>
                  <td className="py-2.5 px-3 text-slate-300 font-bold">{log.object_id || log.entity_id}</td>
                  <td className="py-2.5 px-4 text-slate-300 max-w-xs truncate" title={log.details}>
                    {log.details}
                  </td>
                  <td className="py-2.5 px-4 text-right text-slate-500 text-[11px]">
                    {log.ip_address}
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
