"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { toast } from "react-toastify";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Clock,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import {
  SCAN_STATUS_META,
  formatDateTime,
  formatDuration,
} from "@/components/assessments/scanMeta";

const CVE_PATTERN = /^CVE-\d{4}-\d{4,}$/i;
const PORTS_PATTERN = /^\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$/;

export default function AssessmentsView() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const preselectedTargetId = searchParams.get("target_id") || "";

  const [targets, setTargets] = useState([]);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  // Launch form state
  const [selectedTargetId, setSelectedTargetId] = useState(preselectedTargetId);
  const [cveId, setCveId] = useState("");
  const [ports, setPorts] = useState("");
  const [fingerprint, setFingerprint] = useState(true);
  const [skipHostDiscovery, setSkipHostDiscovery] = useState(false);
  const [formError, setFormError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // Filters
  const [statusFilter, setStatusFilter] = useState("all");
  const [targetFilter, setTargetFilter] = useState("all");

  const authorizedTargets = useMemo(
    () => targets.filter((t) => t.authorized),
    [targets]
  );

  const targetMap = useMemo(() => {
    const map = new Map();
    for (const t of targets) {
      map.set(t.id, t);
    }
    return map;
  }, [targets]);

  const loadData = useCallback(async ({ silent = false } = {}) => {
    if (silent) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    try {
      const [targetsData, scansData] = await Promise.all([
        apiFetch("/targets"),
        apiFetch("/scans"),
      ]);
      const safeTargets = Array.isArray(targetsData) ? targetsData : [];
      const safeScans = Array.isArray(scansData) ? scansData : [];
      setTargets(safeTargets);
      setScans(safeScans);
    } catch (err) {
      toast.error(err?.message || "Failed to load assessments.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    let active = true;

    async function fetchInitial() {
      try {
        const [targetsData, scansData] = await Promise.all([
          apiFetch("/targets"),
          apiFetch("/scans"),
        ]);
        if (!active) return;
        const safeTargets = Array.isArray(targetsData) ? targetsData : [];
        const safeScans = Array.isArray(scansData) ? scansData : [];
        setTargets(safeTargets);
        setScans(safeScans);

        // Keep URL-preselected target if valid & authorized, otherwise default to first authorized
        const authorized = safeTargets.filter((t) => t.authorized);
        if (
          preselectedTargetId &&
          authorized.some((t) => String(t.id) === preselectedTargetId)
        ) {
          setSelectedTargetId(preselectedTargetId);
        } else if (authorized.length > 0) {
          setSelectedTargetId(String(authorized[0].id));
        }
      } catch (err) {
        if (!active) return;
        toast.error(err?.message || "Failed to load assessments.");
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchInitial();
    return () => {
      active = false;
    };
  }, [preselectedTargetId]);

  const stats = useMemo(() => {
    const total = scans.length;
    const active = scans.filter(
      (s) => s.status === "queued" || s.status === "running"
    ).length;
    const completed = scans.filter((s) => s.status === "completed").length;
    const issues = scans.filter(
      (s) => s.status === "failed" || s.status === "partial"
    ).length;
    return { total, active, completed, issues };
  }, [scans]);

  const filteredScans = useMemo(() => {
    return scans.filter((scan) => {
      if (statusFilter !== "all" && scan.status !== statusFilter) {
        return false;
      }
      if (
        targetFilter !== "all" &&
        String(scan.target_id) !== targetFilter
      ) {
        return false;
      }
      return true;
    });
  }, [scans, statusFilter, targetFilter]);

  const handleLaunchScan = async (event) => {
    event.preventDefault();
    setFormError("");

    if (!selectedTargetId) {
      setFormError("Please select an authorized target.");
      return;
    }

    const cleanedCve = cveId.trim().toUpperCase();
    if (cleanedCve && !CVE_PATTERN.test(cleanedCve)) {
      setFormError("CVE ID must match format CVE-YYYY-NNNN (e.g. CVE-2023-0001).");
      return;
    }

    const cleanedPorts = ports.replace(/\s+/g, "");
    if (cleanedPorts && !PORTS_PATTERN.test(cleanedPorts)) {
      setFormError(
        "Ports must be comma-separated numbers or ranges (e.g. 80,443,3000)."
      );
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        target_id: Number(selectedTargetId),
        cve_id: cleanedCve || null,
        ports: cleanedPorts || null,
        skip_host_discovery: skipHostDiscovery,
        fingerprint,
      };
      const created = await apiFetch("/scans", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      toast.success(`Scan #${created.id} queued! Opening live progress...`);
      router.push(`/assessments/${created.id}`);
    } catch (err) {
      const msg = err?.message || "Failed to start assessment.";
      setFormError(msg);
      toast.error(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const inputClasses =
    "w-full rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 outline-none transition-colors focus:border-cyan-600 focus:ring-2 focus:ring-cyan-600/20 disabled:opacity-60 dark:border-slate-700/80 dark:bg-[#060b19] dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-cyan-400 dark:focus:ring-cyan-400/20";

  const statCards = [
    {
      label: "Total Assessments",
      value: stats.total,
      icon: Activity,
      color: "text-cyan-600 dark:text-cyan-400",
    },
    {
      label: "Active (Queued / Running)",
      value: stats.active,
      icon: Clock,
      color: "text-sky-600 dark:text-sky-400",
    },
    {
      label: "Completed",
      value: stats.completed,
      icon: CheckCircle2,
      color: "text-emerald-600 dark:text-emerald-400",
    },
    {
      label: "Partial / Failed",
      value: stats.issues,
      icon: XCircle,
      color: "text-amber-600 dark:text-amber-400",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header row */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Security Assessments
          </h2>
          <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-400">
            Launch Nmap discovery, HTTP fingerprinting, and optional CVE assessment
            against authorized targets.
          </p>
        </div>

        <button
          type="button"
          onClick={() => loadData({ silent: true })}
          disabled={refreshing || loading}
          className="inline-flex items-center gap-2 self-start rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-60 sm:self-auto dark:border-slate-700/80 dark:bg-[#0b1326] dark:text-slate-200 dark:hover:bg-slate-800/70"
        >
          <RefreshCw
            className={`h-4 w-4 ${refreshing ? "animate-spin" : ""}`}
            strokeWidth={1.8}
          />
          <span>Refresh</span>
        </button>
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {statCards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800/80 dark:bg-[#0b1326]"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                  {card.label}
                </span>
                <Icon className={`h-4 w-4 ${card.color}`} strokeWidth={1.8} />
              </div>
              <p className="mt-2 text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {loading ? "—" : card.value}
              </p>
            </div>
          );
        })}
      </div>

      {/* Launch assessment card */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800/80 dark:bg-[#0b1326]">
        <div className="mb-4 flex items-center gap-2">
          <Play className="h-4 w-4 text-cyan-600 dark:text-cyan-400" strokeWidth={2} />
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Launch New Assessment
          </h3>
        </div>

        {!loading && authorizedTargets.length === 0 ? (
          <div className="flex flex-col items-start gap-3 rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-800 sm:flex-row sm:items-center sm:justify-between dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
            <div className="flex items-center gap-2.5">
              <ShieldAlert className="h-5 w-5 shrink-0" strokeWidth={1.8} />
              <span>
                No authorized targets available. Add or authorize a target before
                starting an assessment.
              </span>
            </div>
            <Link
              href="/targets"
              className="shrink-0 rounded-lg bg-amber-600 px-3.5 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-amber-700"
            >
              Go to Targets
            </Link>
          </div>
        ) : (
          <form onSubmit={handleLaunchScan} className="space-y-4">
            {formError && (
              <div
                role="alert"
                className="rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300"
              >
                {formError}
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div>
                <label
                  htmlFor="scan-target"
                  className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Authorized Target
                </label>
                <select
                  id="scan-target"
                  required
                  disabled={submitting || loading}
                  value={selectedTargetId}
                  onChange={(e) => setSelectedTargetId(e.target.value)}
                  className={inputClasses}
                >
                  <option value="">Select a target...</option>
                  {authorizedTargets.map((t) => (
                    <option key={t.id} value={String(t.id)}>
                      {t.label} ({t.value})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="scan-cve"
                  className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Target CVE ID <span className="text-slate-400">(optional)</span>
                </label>
                <input
                  id="scan-cve"
                  type="text"
                  disabled={submitting}
                  value={cveId}
                  onChange={(e) => setCveId(e.target.value)}
                  placeholder="e.g. CVE-2023-0001"
                  className={`${inputClasses} font-mono uppercase`}
                />
              </div>

              <div>
                <label
                  htmlFor="scan-ports"
                  className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Custom Ports <span className="text-slate-400">(optional)</span>
                </label>
                <input
                  id="scan-ports"
                  type="text"
                  disabled={submitting}
                  value={ports}
                  onChange={(e) => setPorts(e.target.value)}
                  placeholder="Default: 80,443,3000,8080,8765"
                  className={`${inputClasses} font-mono`}
                />
              </div>
            </div>

            <div className="flex flex-col gap-3 pt-1 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-5">
                <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    disabled={submitting}
                    checked={fingerprint}
                    onChange={(e) => setFingerprint(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-cyan-600 focus:ring-cyan-500 dark:border-slate-600 dark:bg-slate-900"
                  />
                  <span>Enable HTTP Fingerprinting</span>
                </label>

                <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    disabled={submitting}
                    checked={skipHostDiscovery}
                    onChange={(e) => setSkipHostDiscovery(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-cyan-600 focus:ring-cyan-500 dark:border-slate-600 dark:bg-slate-900"
                  />
                  <span>Skip Host Discovery</span>
                </label>
              </div>

              <button
                type="submit"
                disabled={submitting || loading || !selectedTargetId}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-cyan-700 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
              >
                {submitting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>Starting...</span>
                  </>
                ) : (
                  <>
                    <Play className="h-4 w-4" strokeWidth={2} />
                    <span>Start Assessment</span>
                  </>
                )}
              </button>
            </div>
          </form>
        )}
      </div>

      {/* History filter toolbar */}
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800/80 dark:bg-[#0b1326]">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Assessment History
        </h3>
        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Filter by target"
            value={targetFilter}
            onChange={(e) => setTargetFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-sm text-slate-700 outline-none focus:border-cyan-600 dark:border-slate-700/80 dark:bg-[#060b19] dark:text-slate-200 dark:focus:border-cyan-400"
          >
            <option value="all">All Targets</option>
            {targets.map((t) => (
              <option key={t.id} value={String(t.id)}>
                {t.label}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by scan status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-sm text-slate-700 outline-none focus:border-cyan-600 dark:border-slate-700/80 dark:bg-[#060b19] dark:text-slate-200 dark:focus:border-cyan-400"
          >
            <option value="all">All Status</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="completed">Completed</option>
            <option value="partial">Partial</option>
            <option value="failed">Failed</option>
          </select>
        </div>
      </div>

      {/* History table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800/80 dark:bg-[#0b1326]">
        {loading ? (
          <div className="flex flex-col items-center justify-center gap-2 py-16 text-sm text-slate-500 dark:text-slate-400">
            <Loader2 className="h-6 w-6 animate-spin text-cyan-500" />
            <span>Loading assessments...</span>
          </div>
        ) : scans.length === 0 ? (
          <div className="px-6 py-16 text-center">
            <p className="text-base font-semibold text-slate-900 dark:text-slate-100">
              No assessments run yet
            </p>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Select an authorized target above and click Start Assessment to run
              your first scan.
            </p>
          </div>
        ) : filteredScans.length === 0 ? (
          <div className="px-6 py-14 text-center">
            <p className="text-sm text-slate-600 dark:text-slate-400">
              No assessments match the selected filters.
            </p>
            <button
              type="button"
              onClick={() => {
                setStatusFilter("all");
                setTargetFilter("all");
              }}
              className="mt-2.5 text-sm font-medium text-cyan-700 hover:underline dark:text-cyan-400"
            >
              Clear filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:border-slate-800/80 dark:bg-[#081022] dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3.5">Scan</th>
                  <th className="px-5 py-3.5">Target</th>
                  <th className="px-5 py-3.5">CVE</th>
                  <th className="px-5 py-3.5">Status</th>
                  <th className="px-5 py-3.5">Started</th>
                  <th className="px-5 py-3.5">Duration</th>
                  <th className="px-5 py-3.5 text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {filteredScans.map((scan) => {
                  const target = targetMap.get(scan.target_id);
                  const meta = SCAN_STATUS_META[scan.status] || SCAN_STATUS_META.queued;
                  const StatusIcon = meta.icon;

                  return (
                    <tr
                      key={scan.id}
                      className="transition-colors hover:bg-slate-50/80 dark:hover:bg-slate-800/30"
                    >
                      <td className="px-5 py-3.5 font-mono text-xs font-semibold text-slate-700 dark:text-slate-300">
                        #{scan.id}
                      </td>
                      <td className="px-5 py-3.5">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {target?.label || `Target #${scan.target_id}`}
                        </div>
                        {target?.value && (
                          <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                            {target.value}
                          </div>
                        )}
                      </td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-600 dark:text-slate-400">
                        {scan.cve_id || "Discovery only"}
                      </td>
                      <td className="px-5 py-3.5">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${meta.className}`}
                        >
                          <StatusIcon
                            className={`h-3 w-3 ${meta.spin ? "animate-spin" : ""}`}
                            strokeWidth={2}
                          />
                          {meta.label}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-5 py-3.5 text-xs text-slate-500 dark:text-slate-400">
                        {formatDateTime(scan.started_at)}
                      </td>
                      <td className="whitespace-nowrap px-5 py-3.5 text-xs text-slate-500 dark:text-slate-400">
                        {formatDuration(scan.started_at, scan.finished_at)}
                      </td>
                      <td className="px-5 py-3.5 text-right">
                        <Link
                          href={`/assessments/${scan.id}`}
                          className="inline-flex items-center gap-1 rounded-lg bg-cyan-50 px-3 py-1.5 text-xs font-medium text-cyan-700 ring-1 ring-inset ring-cyan-600/20 transition-colors hover:bg-cyan-100 dark:bg-cyan-500/10 dark:text-cyan-300 dark:ring-cyan-400/25 dark:hover:bg-cyan-500/20"
                        >
                          <span>View</span>
                          <ArrowRight className="h-3 w-3" strokeWidth={2} />
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
