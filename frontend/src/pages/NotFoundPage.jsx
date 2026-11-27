import { Link } from 'react-router-dom';

export function NotFoundPage() {
  return (
    <section className="mx-auto max-w-xl rounded-lg border border-slate-800 bg-[#0b1218] p-6">
      <p className="text-xs uppercase tracking-[0.18em] text-cyan-300">404</p>
      <h1 className="mt-1 text-2xl font-semibold text-white">Page not available</h1>
      <p className="mt-2 text-sm leading-6 text-slate-300">
        This screen is not part of Phase 3. Only Overview, SSH Security, and Firewall Security are enabled.
      </p>
      <Link className="mt-4 inline-block text-sm font-medium text-cyan-300 hover:text-cyan-200" to="/">
        Return to overview
      </Link>
    </section>
  );
}
