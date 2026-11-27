import {
  FileText,
  Flame,
  FolderLock,
  History,
  LayoutDashboard,
  ListChecks,
  Lock,
  Settings,
  ShieldCheck,
  TerminalSquare,
  Users,
} from 'lucide-react';
import { NavLink, Outlet } from 'react-router-dom';

const NAV = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/ssh', label: 'SSH Security', icon: TerminalSquare },
  { to: '/firewall', label: 'Firewall Security', icon: Flame },
  { to: '/users', label: 'Users & Privilege', icon: Users },
  { to: '/permissions', label: 'File Permissions', icon: FolderLock },
  { to: '/findings', label: 'Findings', icon: ListChecks },
  { to: '/history', label: 'Audit History', icon: History },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function AppShell() {
  return (
    <div className="min-h-screen md:grid md:grid-cols-[250px_minmax(0,1fr)]">
      <aside className="border-b border-slate-800 bg-[#0b1218] px-4 py-5 md:border-b-0 md:border-r md:px-5">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-md border border-cyan-900 bg-cyan-950/70 text-cyan-200">
            <ShieldCheck aria-hidden="true" size={20} />
          </span>
          <div>
            <p className="text-xs tracking-[0.18em] text-cyan-300/80">NS</p>
            <p className="text-sm font-semibold text-white">NixShield</p>
          </div>
        </div>

        <nav className="mt-7" aria-label="Primary navigation">
          <p className="mb-2 px-2 text-[11px] uppercase tracking-[0.16em] text-slate-500">Workspace</p>
          <ul className="space-y-1">
            {NAV.map((item) => {
              const Icon = item.icon;
              if (item.upcoming) {
                return (
                  <li key={item.label}>
                    <span
                      aria-disabled="true"
                      className="flex cursor-not-allowed items-center gap-3 rounded-md px-2.5 py-2 text-sm text-slate-500"
                    >
                      <Icon aria-hidden="true" size={16} />
                      <span className="flex-1">{item.label}</span>
                      <span className="rounded border border-slate-800 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-slate-500">
                        {item.upcoming}
                      </span>
                    </span>
                  </li>
                );
              }
              return (
                <li key={item.label}>
                  <NavLink
                    to={item.to}
                    end={item.end}
                    className={({ isActive }) =>
                      `flex items-center gap-3 rounded-md px-2.5 py-2 text-sm transition-colors ${
                        isActive
                          ? 'bg-cyan-950/80 font-medium text-cyan-100'
                          : 'text-slate-300 hover:bg-slate-900 hover:text-white'
                      }`
                    }
                  >
                    <Icon aria-hidden="true" size={16} />
                    {item.label}
                  </NavLink>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="mt-8 rounded-md border border-slate-800 bg-[#071018] p-3">
          <p className="flex items-center gap-2 text-xs font-medium text-emerald-300">
            <Lock aria-hidden="true" size={13} />
            Read-only mode
          </p>
          <p className="mt-1.5 text-xs leading-5 text-slate-400">
            No SSH, firewall, service, or file changes are made. The API binds to loopback only.
          </p>
        </div>
      </aside>

      <main className="min-w-0 px-4 py-6 sm:px-6 lg:px-8">
        <Outlet />
      </main>
    </div>
  );
}
