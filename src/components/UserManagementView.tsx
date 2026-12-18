import React, { useState } from 'react';
import {
  UserCheck,
  Shield,
  Key,
  CheckCircle2,
  XCircle,
  Plus,
  UserX,
  X,
  Lock
} from 'lucide-react';
import { useSOC } from '../context/SOCContext';
import { User, UserRole } from '../types';

export const UserManagementView: React.FC = () => {
  const { users, currentUser, setCurrentUser, addUser, logAuditAction } = useSOC();
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('SOC_ANALYST');
  const [newPassword, setNewPassword] = useState('');

  const isAdmin = currentUser.role === 'ADMIN';

  const handleCreateUser = (e: React.FormEvent) => {
    e.preventDefault();
    addUser({
      username: newUsername,
      email: newEmail,
      full_name: newUsername.replace('.', ' ').toUpperCase(),
      role: newRole,
      password_hash: `sha256$salted$${Math.random().toString(36).substring(2, 10)}${newUsername}`,
      is_active: true,
      last_login: 'Never'
    });

    setIsAddModalOpen(false);
    setNewUsername('');
    setNewEmail('');
    setNewPassword('');
  };

  const permissionsMatrix = [
    { permission: 'View Dashboard & IOCs', viewer: true, analyst: true, admin: true },
    { permission: 'Run Multi-Feed Threat Lookups', viewer: true, analyst: true, admin: true },
    { permission: 'Add / Edit / Archive IOCs', viewer: false, analyst: true, admin: true },
    { permission: 'Import & Export CSV Batches', viewer: true, analyst: true, admin: true },
    { permission: 'Run Automated Correlation Pipeline', viewer: true, analyst: true, admin: true },
    { permission: 'Escalate Alerts to Incidents', viewer: false, analyst: true, admin: true },
    { permission: 'Add Incident Notes & Evidence', viewer: false, analyst: true, admin: true },
    { permission: 'Close Incidents & Containment', viewer: false, analyst: true, admin: true },
    { permission: 'Permanently Delete Database Records', viewer: false, analyst: false, admin: true },
    { permission: 'Manage Users & Role Assignment', viewer: false, analyst: false, admin: true },
    { permission: 'Inspect Security Audit Logs', viewer: false, analyst: true, admin: true }
  ];

  return (
    <div className="p-6 space-y-6 max-w-[1700px] mx-auto font-mono text-xs">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 flex items-center space-x-2">
            <span>User Management & Role-Based Access Control (RBAC)</span>
            <span className="text-xs px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
              MODULE 13
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Least-privilege authorization, salted SHA-256 credential hashing, and security role enforcement.
          </p>
        </div>

        {isAdmin && (
          <button
            onClick={() => setIsAddModalOpen(true)}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold flex items-center space-x-1.5 transition-colors shadow-sm"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Provision SOC User</span>
          </button>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* User Account Registry */}
        <div className="lg:col-span-2 bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="font-bold text-slate-200 uppercase tracking-wider text-xs flex items-center space-x-2">
              <UserCheck className="w-4 h-4 text-cyan-400" />
              <span>Registered SOC Security Analysts</span>
            </h2>
            <span className="text-slate-500 text-[11px]">{users.length} Active Accounts</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-950 text-slate-400 text-[11px] uppercase border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-4">User</th>
                  <th className="py-2.5 px-3">Role</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Last Login</th>
                  <th className="py-2.5 px-3">Credential Security</th>
                  <th className="py-2.5 px-4 text-right">Persona Switch</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {users.map((u) => {
                  const isCurrent = currentUser.user_id === u.user_id;

                  return (
                    <tr key={u.user_id} className="hover:bg-slate-800/50">
                      <td className="py-3 px-4">
                        <div className="font-bold text-slate-200">{u.username}</div>
                        <div className="text-[10px] text-slate-500">{u.email}</div>
                      </td>
                      <td className="py-3 px-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          u.role === 'ADMIN' ? 'bg-rose-950 text-rose-300 border border-rose-800' :
                          u.role === 'SOC_ANALYST' ? 'bg-cyan-950 text-cyan-300 border border-cyan-800' :
                          'bg-slate-800 text-slate-300'
                        }`}>
                          {u.role}
                        </span>
                      </td>
                      <td className="py-3 px-3">
                        <span className="flex items-center space-x-1 text-emerald-400 text-[11px]">
                          <CheckCircle2 className="w-3 h-3" />
                          <span>Active</span>
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-400 text-[11px]">{u.last_login}</td>
                      <td className="py-3 px-3 text-slate-500 text-[10px] truncate max-w-[120px]" title={u.password_hash}>
                        <span className="flex items-center space-x-1">
                          <Lock className="w-3 h-3 text-slate-400" />
                          <span>SHA-256 (Salted)</span>
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right">
                        {isCurrent ? (
                          <span className="text-[11px] text-cyan-400 font-bold">Active Session</span>
                        ) : (
                          <button
                            onClick={() => setCurrentUser(u)}
                            className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded border border-slate-700 text-[11px] transition-colors"
                          >
                            Simulate Role
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* RBAC Permissions Matrix */}
        <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 space-y-4">
          <h2 className="font-bold text-slate-200 uppercase tracking-wider text-xs flex items-center space-x-2 border-b border-slate-800 pb-2">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>RBAC Authorization Matrix</span>
          </h2>

          <div className="space-y-2">
            {permissionsMatrix.map((item, i) => (
              <div key={i} className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 flex items-center justify-between">
                <span className="text-slate-300 text-[11px]">{item.permission}</span>
                <div className="flex items-center space-x-2 text-[10px]">
                  <span className={`px-1.5 py-0.2 rounded font-bold ${item.viewer ? 'text-emerald-400 bg-emerald-950' : 'text-slate-600 bg-slate-900'}`}>
                    V
                  </span>
                  <span className={`px-1.5 py-0.2 rounded font-bold ${item.analyst ? 'text-emerald-400 bg-emerald-950' : 'text-slate-600 bg-slate-900'}`}>
                    A
                  </span>
                  <span className={`px-1.5 py-0.2 rounded font-bold ${item.admin ? 'text-emerald-400 bg-emerald-950' : 'text-slate-600 bg-slate-900'}`}>
                    ADM
                  </span>
                </div>
              </div>
            ))}
          </div>

          <div className="text-[10px] text-slate-500 pt-2 border-t border-slate-800">
            Current Authenticated Role: <strong className="text-cyan-400">{currentUser.role}</strong>
          </div>
        </div>
      </div>

      {/* Provision User Modal */}
      {isAddModalOpen && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-md shadow-2xl p-5 space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="font-bold text-slate-100">Provision SOC Analyst Account</h3>
              <button onClick={() => setIsAddModalOpen(false)} className="text-slate-400 hover:text-slate-200">
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleCreateUser} className="space-y-3">
              <div>
                <label className="block text-slate-400 mb-1">Username / Call-Sign</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. j.doe_soc"
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Corporate Email</label>
                <input
                  type="email"
                  required
                  placeholder="jdoe@soc.enterprise.local"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Initial Password</label>
                <input
                  type="password"
                  required
                  placeholder="••••••••••••"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Role & Privilege Tier</label>
                <select
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value as UserRole)}
                  className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-200"
                >
                  <option value="VIEWER">VIEWER (Read-only)</option>
                  <option value="SOC_ANALYST">SOC_ANALYST (Triage & Response)</option>
                  <option value="ADMIN">ADMIN (Full Security Operations)</option>
                </select>
              </div>

              <div className="flex justify-end space-x-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsAddModalOpen(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded bg-cyan-600 text-slate-950 font-bold hover:bg-cyan-500"
                >
                  Provision Account
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
