"use client";

import { usePathname } from "next/navigation";
import { Menu, User, X } from "lucide-react";
import ThemeToggle from "@/components/ThemeToggle";
import { getRouteTitle } from "@/lib/navigation";

export default function Topbar({ mobileOpen, onToggleMobile, userEmail }) {
  const pathname = usePathname();
  const title = getRouteTitle(pathname);

  return (
    <header className="sticky top-0 z-20 flex h-16 shrink-0 items-center justify-between border-b border-slate-200 bg-white/95 px-4 backdrop-blur transition-colors md:px-6 dark:border-slate-800/80 dark:bg-[#0b1326]/95">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onToggleMobile}
          aria-label="Toggle navigation"
          className="inline-flex items-center justify-center rounded-md border border-slate-200 bg-slate-100 p-1.5 text-slate-700 transition-colors hover:border-cyan-500/50 hover:text-cyan-700 md:hidden dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-300 dark:hover:border-cyan-500/40 dark:hover:text-cyan-300"
        >
          {mobileOpen ? (
            <X className="h-4 w-4" strokeWidth={1.8} />
          ) : (
            <Menu className="h-4 w-4" strokeWidth={1.8} />
          )}
        </button>

        <h1 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
          {title}
        </h1>
      </div>

      <div className="flex items-center gap-3">
        {userEmail && (
          <div className="hidden items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 sm:flex dark:border-slate-800 dark:bg-slate-900/70 dark:text-slate-300">
            <User className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" strokeWidth={1.8} />
            <span className="max-w-[220px] truncate">{userEmail}</span>
          </div>
        )}
        <ThemeToggle />
      </div>
    </header>
  );
}
