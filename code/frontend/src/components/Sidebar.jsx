"use client";

import Image from "next/image";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  Crosshair,
  FileText,
  LayoutDashboard,
  LogOut,
  Settings,
  ShieldAlert,
} from "lucide-react";
import { NAV_ROUTES, isRouteActive } from "@/lib/navigation";

const ROUTE_ICONS = {
  "/": LayoutDashboard,
  "/targets": Crosshair,
  "/assessments": Activity,
  "/findings": ShieldAlert,
  "/reports": FileText,
  "/settings": Settings,
};

export default function Sidebar({ mobileOpen, onCloseMobile, onLogout }) {
  const pathname = usePathname();

  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/70 backdrop-blur-xs md:hidden"
          onClick={onCloseMobile}
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 shrink-0 flex-col border-r border-slate-200 bg-white text-slate-700 transition-transform duration-200 md:static md:translate-x-0 dark:border-slate-800/80 dark:bg-[#0a1122] dark:text-slate-300 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center gap-2.5 border-b border-slate-200 px-5 dark:border-slate-800/80">
          <Image
            src="/logo.png"
            alt="BreachPoint logo"
            width={32}
            height={32}
            priority
            className="h-8 w-8 shrink-0 object-contain"
          />
          <div className="flex flex-col">
            <span className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Breach<span className="text-cyan-600 dark:text-cyan-400">Point</span>
            </span>
          </div>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4" aria-label="Sidebar navigation">
          {NAV_ROUTES.map((item) => {
            const active = isRouteActive(pathname, item.href);
            const Icon = ROUTE_ICONS[item.href];
            return (
              <Link
                key={item.href}
                href={item.href}
                onClick={onCloseMobile}
                className={`flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                  active
                    ? "bg-cyan-50 text-cyan-700 ring-1 ring-inset ring-cyan-600/20 dark:bg-cyan-500/10 dark:text-cyan-300 dark:ring-cyan-400/25"
                    : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/50 dark:hover:text-slate-100"
                }`}
              >
                {Icon && (
                  <Icon
                    className={`h-4 w-4 ${active ? "text-cyan-600 dark:text-cyan-400" : "text-slate-400 dark:text-slate-500"}`}
                    strokeWidth={1.8}
                  />
                )}
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 p-3 dark:border-slate-800/80">
          <button
            type="button"
            onClick={onLogout}
            className="flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium text-red-600 transition-colors hover:bg-red-50 hover:text-red-700 dark:text-red-400 dark:hover:bg-red-500/10 dark:hover:text-red-300"
          >
            <LogOut className="h-4 w-4 text-red-600 dark:text-red-400" strokeWidth={1.8} />
            <span>Logout</span>
          </button>
        </div>
      </aside>
    </>
  );
}
