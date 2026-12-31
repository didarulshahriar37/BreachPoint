"use client";

import { usePathname } from "next/navigation";
import { Menu, X } from "lucide-react";
import { getRouteTitle } from "@/lib/navigation";

export default function Topbar({ mobileOpen, onToggleMobile }) {
  const pathname = usePathname();
  const title = getRouteTitle(pathname);

  return (
    <header className="sticky top-0 z-20 flex h-16 shrink-0 items-center justify-between border-b border-slate-800/80 bg-[#0b1326]/95 px-4 backdrop-blur md:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onToggleMobile}
          aria-label="Toggle navigation"
          className="inline-flex items-center justify-center rounded-md border border-slate-800 bg-slate-900/70 p-1.5 text-slate-300 transition-colors hover:border-cyan-500/40 hover:text-cyan-300 md:hidden"
        >
          {mobileOpen ? (
            <X className="h-4 w-4" strokeWidth={1.8} />
          ) : (
            <Menu className="h-4 w-4" strokeWidth={1.8} />
          )}
        </button>

        <h1 className="text-xl font-bold tracking-tight text-slate-100">
          {title}
        </h1>
      </div>

      <div className="flex items-center gap-3" />
    </header>
  );
}
