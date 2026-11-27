import { Shield } from 'lucide-react';
import type { ReactNode } from 'react';

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <div className="min-h-screen md:grid md:grid-cols-[240px_1fr]">
      <aside className="border-b border-slate-800 bg-[#0c1722] px-5 py-6 md:border-b-0 md:border-r">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-md bg-cyan-900 text-cyan-100">
            <Shield aria-hidden="true" size={20} />
          </span>
          <div>
            <p className="text-xs tracking-[0.16em] text-cyan-200/80">LSA</p>
            <p className="text-sm font-semibold text-white">Security Auditor</p>
          </div>
        </div>
        <nav className="mt-8" aria-label="Audit modules">
          <p className="mb-2 text-xs uppercase tracking-wide text-slate-500">Module</p>
          <p className="rounded-md bg-cyan-950 px-3 py-2 text-sm font-medium text-cyan-100">SSH Security</p>
        </nav>
        <p className="mt-6 text-xs leading-5 text-slate-400">
          Read-only audit. This screen does not change SSH settings, services, or file permissions.
        </p>
      </aside>
      <main className="px-5 py-6 md:px-8">{children}</main>
    </div>
  );
}
