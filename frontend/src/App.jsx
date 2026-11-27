import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { AppShell } from './layouts/AppShell';
import { FirewallPage } from './pages/FirewallPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { OverviewPage } from './pages/OverviewPage';
import { SshPage } from './pages/SshPage';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<OverviewPage />} />
          <Route path="ssh" element={<SshPage />} />
          <Route path="firewall" element={<FirewallPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
