import React, { useState } from 'react';
import { SOCProvider, useSOC } from './context/SOCContext';
import { Navbar } from './components/Navbar';
import { Sidebar } from './components/Sidebar';
import { DashboardView } from './components/DashboardView';
import { SplunkSearchView } from './components/SplunkSearchView';
import { IOCManagementView } from './components/IOCManagementView';
import { ThreatIntelView } from './components/ThreatIntelView';
import { MalwareView } from './components/MalwareView';
import { ThreatActorsView } from './components/ThreatActorsView';
import { MitreMatrixView } from './components/MitreMatrixView';
import { AlertManagementView } from './components/AlertManagementView';
import { CorrelationEngineView } from './components/CorrelationEngineView';
import { RiskEngineView } from './components/RiskEngineView';
import { IncidentManagementView } from './components/IncidentManagementView';
import { InvestigationWorkspaceView } from './components/InvestigationWorkspaceView';
import { ReportsAnalyticsView } from './components/ReportsAnalyticsView';
import { UserManagementView } from './components/UserManagementView';
import { AuditLogsView } from './components/AuditLogsView';
import { PythonCodeModal } from './components/PythonCodeModal';
import { SQLConsoleModal } from './components/SQLConsoleModal';

const MainLayout: React.FC = () => {
  const { activeTab, setActiveTab } = useSOC();
  const [isPythonModalOpen, setIsPythonModalOpen] = useState(false);
  const [isSQLModalOpen, setIsSQLModalOpen] = useState(false);

  const renderActiveView = () => {
    switch (activeTab) {
      case 'dashboard':
        return <DashboardView />;
      case 'splunk_search':
        return <SplunkSearchView />;
      case 'iocs':
        return <IOCManagementView />;
      case 'threat_intel':
        return <ThreatIntelView />;
      case 'malware':
        return <MalwareView />;
      case 'threat_actors':
        return <ThreatActorsView />;
      case 'mitre':
        return <MitreMatrixView />;
      case 'alerts':
        return <AlertManagementView />;
      case 'correlation':
        return <CorrelationEngineView />;
      case 'risk_engine':
        return <RiskEngineView />;
      case 'incidents':
        return <IncidentManagementView />;
      case 'investigation':
        return <InvestigationWorkspaceView />;
      case 'reports':
        return <ReportsAnalyticsView />;
      case 'users':
        return <UserManagementView />;
      case 'audit_logs':
        return <AuditLogsView />;
      default:
        return <DashboardView />;
    }
  };

  return (
    <div className="flex flex-col h-screen w-screen overflow-hidden bg-slate-950 text-slate-100 selection:bg-cyan-500/30 selection:text-cyan-200">
      <Navbar
        onOpenPythonCode={() => setIsPythonModalOpen(true)}
        onOpenSQLConsole={() => setIsSQLModalOpen(true)}
        onOpenCorrelationModal={() => setActiveTab('correlation')}
      />
      <div className="flex flex-1 overflow-hidden">
        <Sidebar />
        <div className="flex-1 overflow-y-auto bg-slate-950 text-slate-100">
          {renderActiveView()}
        </div>
      </div>

      <PythonCodeModal
        isOpen={isPythonModalOpen}
        onClose={() => setIsPythonModalOpen(false)}
      />
      <SQLConsoleModal
        isOpen={isSQLModalOpen}
        onClose={() => setIsSQLModalOpen(false)}
      />
    </div>
  );
};

export default function App() {
  return (
    <SOCProvider>
      <MainLayout />
    </SOCProvider>
  );
}
