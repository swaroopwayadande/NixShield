import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { AppShell } from './layouts/AppShell';
import { FindingsPage } from './pages/FindingsPage';
import { FirewallPage } from './pages/FirewallPage';
import { HistoryPage } from './pages/HistoryPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { OverviewPage } from './pages/OverviewPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { SshPage } from './pages/SshPage';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<OverviewPage />} />
          <Route path="ssh" element={<SshPage />} />
          <Route path="firewall" element={<FirewallPage />} />
          <Route path="findings" element={<FindingsPage />} />
          <Route path="history" element={<HistoryPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
