"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { toast } from "react-toastify";
import {
  AlertTriangle,
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  Download,
  ExternalLink,
  Loader2,
  Radio,
  RefreshCw,
  Server,
  Terminal,
} from "lucide-react";
import { API_BASE_URL, apiFetch } from "@/lib/api";
import { getStoredToken } from "@/lib/auth";
import {
  SCAN_STATUS_META,
  TERMINAL_STATUSES,
  formatDateTime,
  formatDuration,
} from "@/components/assessments/scanMeta";

const EVENT_BADGE_CLASSES = {
  queued: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
  scan_started: "bg-sky-100 text-sky-700 dark:bg-sky-500/15 dark:text-sky-300",
  discovery_running:
    "bg-cyan-100 text-cyan-700 dark:bg-cyan-500/15 dark:text-cyan-300",
  discovery_completed:
    "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300",
  agent_queued:
    "bg-indigo-100 text-indigo-700 dark:bg-indigo-500/15 dark:text-indigo-300",
  agent_completed:
    "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300",
  agent_failed: "bg-amber-100 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300",
  scan_completed:
    "bg-emerald-100 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300",
  scan_partial:
    "bg-amber-100 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300",
  scan_failed: "bg-red-100 text-red-700 dark:bg-red-500/15 dark:text-red-300",
};

export default function AssessmentDetailView({ scanId }) {
  const [scan, setScan] = useState(null);
  const [target, setTarget] = useState(null);
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);
  const [streamState, setStreamState] = useState("connecting"); // connecting | live | done | error
  const [exportingFormat, setExportingFormat] = useState(null);
  const [showRawJson, setShowRawJson] = useState(false);
  const seenEventIdsRef = useRef(new Set());

  const fetchScanDetail = useCallback(async () => {
    try {
      const scanData = await apiFetch(`/scans/${scanId}`);
      setScan(scanData);
      setNotFound(false);
      if (scanData?.target_id) {
        try {
          const targetData = await apiFetch(`/targets/${scanData.target_id}`);
          setTarget(targetData);
        } catch {
          // Target metadata is optional for displaying scan results.
        }
      }
      return scanData;
    } catch (err) {
      if (err.status === 404) {
        setNotFound(true);
      } else {
        toast.error(err?.message || "Failed to load scan details.");
      }
      return null;
    } finally {
      setLoading(false);
    }
  }, [scanId]);

  useEffect(() => {
    let active = true;
    seenEventIdsRef.current = new Set();

    async function loadInitial() {
      await fetchScanDetail();
    }
    loadInitial();

    // Authenticated SSE stream via fetch() ReadableStream (EventSource cannot send Bearer header).
    const controller = new AbortController();

    async function connectEventStream() {
      const token = getStoredToken();
      if (!token) {
        if (active) setStreamState("error");
        return;
      }

      try {
        const response = await fetch(`${API_BASE_URL}/scans/${scanId}/events`, {
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: "text/event-stream",
          },
          signal: controller.signal,
        });

        if (!response.ok || !response.body) {
          if (active) setStreamState("error");
          return;
        }

        if (active) setStreamState("live");

        const reader = response.body.getReader();
        const decoder = new TextDecoder("utf-8");
        let buffer = "";

        while (active) {
          const { value, done } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const blocks = buffer.split("\n\n");
          buffer = blocks.pop() || "";

          for (const block of blocks) {
            if (!block.trim()) continue;

            let eventType = "message";
            const dataLines = [];

            for (const line of block.split("\n")) {
              if (line.startsWith("event:")) {
                eventType = line.slice(6).trim();
              } else if (line.startsWith("data:")) {
                dataLines.push(line.slice(5).trim());
              }
            }

            if (dataLines.length === 0) continue;
            const rawData = dataLines.join("\n");

            if (eventType === "done") {
              if (active) {
                setStreamState("done");
                fetchScanDetail();
              }
              return;
            }

            try {
              const parsed = JSON.parse(rawData);
              if (parsed.id && !seenEventIdsRef.current.has(parsed.id)) {
                seenEventIdsRef.current.add(parsed.id);
                if (active) {
                  setEvents((prev) => [...prev, parsed]);
                }
              }
              if (
                eventType === "discovery_completed" ||
                eventType === "scan_completed" ||
                eventType === "scan_partial" ||
                eventType === "scan_failed"
              ) {
                if (active) {
                  fetchScanDetail();
                }
              }
            } catch {
              // Skip malformed SSE payloads.
            }
          }
        }

        if (active) {
          setStreamState("done");
        }
      } catch (err) {
        if (err.name === "AbortError") return;
        if (active) setStreamState("error");
      }
    }

    connectEventStream();

    return () => {
      active = false;
      controller.abort();
    };
  }, [scanId, fetchScanDetail]);

  const handleExport = async (format) => {
    setExportingFormat(format);
    try {
      const token = getStoredToken();
      const response = await fetch(
        `${API_BASE_URL}/reports/${scanId}?format=${format}`,
        {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        }
      );
      if (!response.ok) {
        throw new Error(`Failed to export ${format.toUpperCase()} report.`);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `breachpoint-scan-${scanId}.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      toast.success(`Downloaded ${format.toUpperCase()} report.`);
    } catch (err) {
      toast.error(err?.message || "Report export failed.");
    } finally {
      setExportingFormat(null);
    }
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center gap-2 py-24 text-sm text-slate-500 dark:text-slate-400">
        <Loader2 className="h-6 w-6 animate-spin text-cyan-500" />
        <span>Loading assessment #{scanId}...</span>
      </div>
    );
  }

  if (notFound || !scan) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-10 text-center dark:border-slate-800/80 dark:bg-[#0b1326]">
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          Assessment not found
        </h2>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          Scan #{scanId} does not exist or you do not have access to it.
        </p>
        <Link
          href="/assessments"
          className="mt-5 inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-700 dark:bg-cyan-500 dark:text-slate-950"
        >
          <ArrowLeft className="h-4 w-4" />
          <span>Back to Assessments</span>
        </Link>
      </div>
    );
  }

  const statusMeta = SCAN_STATUS_META[scan.status] || SCAN_STATUS_META.queued;
  const StatusIcon = statusMeta.icon;
  const result = scan.scan_result_json || {};
  const hosts = Array.isArray(result.hosts) ? result.hosts : [];
  const errors = Array.isArray(result.errors) ? result.errors : [];
  const isTerminal = TERMINAL_STATUSES.has(scan.status);

  return (
    <div className="space-y-6">
      {/* Header & actions */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
        <div>
          <Link
            href="/assessments"
            className="mb-2 inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 transition-colors hover:text-cyan-600 dark:text-slate-400 dark:hover:text-cyan-400"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            <span>Back to Assessments</span>
          </Link>

          <div className="flex flex-wrap items-center gap-3">
            <h2 className="text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
              Assessment #{scan.id}
            </h2>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${statusMeta.className}`}
            >
              <StatusIcon
                className={`h-3 w-3 ${statusMeta.spin ? "animate-spin" : ""}`}
                strokeWidth={2}
              />
              {statusMeta.label}
            </span>
            {scan.cve_id && (
              <span className="rounded-full bg-indigo-50 px-2.5 py-0.5 font-mono text-xs font-medium text-indigo-700 ring-1 ring-inset ring-indigo-600/20 dark:bg-indigo-500/10 dark:text-indigo-300 dark:ring-indigo-400/25">
                {scan.cve_id}
              </span>
            )}
          </div>

          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {target ? (
              <>
                <span className="font-medium text-slate-900 dark:text-slate-200">
                  {target.label}
                </span>{" "}
                — <code className="font-mono text-xs">{target.value}</code>
              </>
            ) : (
              `Target #${scan.target_id}`
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => fetchScanDetail()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700/80 dark:bg-[#0b1326] dark:text-slate-200 dark:hover:bg-slate-800/70"
          >
            <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.8} />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            disabled={exportingFormat !== null}
            onClick={() => handleExport("csv")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-60 dark:border-slate-700/80 dark:bg-[#0b1326] dark:text-slate-200 dark:hover:bg-slate-800/70"
          >
            {exportingFormat === "csv" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" strokeWidth={1.8} />
            )}
            <span>Export CSV</span>
          </button>

          <button
            type="button"
            disabled={exportingFormat !== null}
            onClick={() => handleExport("pdf")}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-2 text-xs font-semibold text-white transition-colors hover:bg-cyan-700 disabled:opacity-60 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
          >
            {exportingFormat === "pdf" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" strokeWidth={2} />
            )}
            <span>Export PDF</span>
          </button>
        </div>
      </div>

      {/* Metadata strip */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800/80 dark:bg-[#0b1326]">
          <span className="text-xs text-slate-500 dark:text-slate-400">Started</span>
          <p className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
            {formatDateTime(scan.started_at)}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800/80 dark:bg-[#0b1326]">
          <span className="text-xs text-slate-500 dark:text-slate-400">Finished</span>
          <p className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
            {formatDateTime(scan.finished_at)}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800/80 dark:bg-[#0b1326]">
          <span className="text-xs text-slate-500 dark:text-slate-400">Duration</span>
          <p className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
            {formatDuration(scan.started_at, scan.finished_at)}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800/80 dark:bg-[#0b1326]">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Discovered Hosts
          </span>
          <p className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
            {hosts.length}
          </p>
        </div>
      </div>

      {/* Errors banner */}
      {errors.length > 0 && (
        <div className="rounded-xl border border-red-200 bg-red-50 p-4 dark:border-red-500/30 dark:bg-red-500/10">
          <div className="flex items-center gap-2 text-sm font-semibold text-red-800 dark:text-red-300">
            <AlertTriangle className="h-4 w-4" strokeWidth={2} />
            <span>Assessment Errors</span>
          </div>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-red-700 dark:text-red-300/90">
            {errors.map((err, idx) => (
              <li key={idx} className="font-mono">
                {err}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Live SSE progress console */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800/80 dark:bg-[#0b1326]">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800/80">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-cyan-600 dark:text-cyan-400" strokeWidth={1.8} />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Live Progress &amp; Event Log
            </h3>
          </div>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
              streamState === "live" && !isTerminal
                ? "bg-cyan-50 text-cyan-700 dark:bg-cyan-500/10 dark:text-cyan-300"
                : streamState === "error"
                ? "bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-300"
                : "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400"
            }`}
          >
            <Radio
              className={`h-3 w-3 ${
                streamState === "live" && !isTerminal ? "animate-pulse" : ""
              }`}
            />
            {streamState === "live" && !isTerminal
              ? "Live SSE"
              : streamState === "error"
              ? "Stream error"
              : "Closed"}
          </span>
        </div>

        <div className="max-h-72 overflow-y-auto bg-slate-950 p-4 font-mono text-xs text-slate-300">
          {events.length === 0 ? (
            <p className="text-slate-500">
              {isTerminal
                ? "No progress events recorded for this scan."
                : "Waiting for scan events..."}
            </p>
          ) : (
            <ul className="space-y-2">
              {events.map((ev) => {
                const badgeClass =
                  EVENT_BADGE_CLASSES[ev.event_type] ||
                  "bg-slate-800 text-slate-300";
                return (
                  <li key={ev.id} className="flex flex-wrap items-start gap-2.5">
                    <span className="shrink-0 text-slate-500">
                      {formatDateTime(ev.timestamp)}
                    </span>
                    <span
                      className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${badgeClass}`}
                    >
                      {ev.event_type}
                    </span>
                    <span className="min-w-0 flex-1 break-words text-slate-200">
                      {ev.message}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>

      {/* Discovered hosts & services */}
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <Server className="h-4 w-4 text-cyan-600 dark:text-cyan-400" strokeWidth={1.8} />
          <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Discovered Hosts &amp; Services
          </h3>
        </div>

        {hosts.length === 0 ? (
          <div className="rounded-xl border border-slate-200 bg-white px-6 py-12 text-center text-sm text-slate-500 dark:border-slate-800/80 dark:bg-[#0b1326] dark:text-slate-400">
            {isTerminal
              ? "No reachable hosts or open services were discovered."
              : "Discovery results will appear here once Phase 1 finishes."}
          </div>
        ) : (
          hosts.map((host) => {
            const services = Array.isArray(host.services) ? host.services : [];
            return (
              <div
                key={host.ip}
                className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800/80 dark:bg-[#0b1326]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-5 py-3 dark:border-slate-800/80 dark:bg-[#081022]">
                  <div className="flex items-center gap-2.5">
                    <span className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {host.ip}
                    </span>
                    {host.hostname && (
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        ({host.hostname})
                      </span>
                    )}
                  </div>
                  <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-700 ring-1 ring-inset ring-emerald-600/20 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/25">
                    {host.state || "unknown"}
                  </span>
                </div>

                {services.length === 0 ? (
                  <p className="px-5 py-4 text-xs text-slate-500 dark:text-slate-400">
                    No open services detected on this host.
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:border-slate-800/80 dark:text-slate-400">
                        <tr>
                          <th className="px-5 py-3">Port</th>
                          <th className="px-5 py-3">Service</th>
                          <th className="px-5 py-3">Product / Version</th>
                          <th className="px-5 py-3">HTTP Fingerprint</th>
                          <th className="px-5 py-3">CPE</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800/60">
                        {services.map((svc) => {
                          const techs = svc.http?.technologies || [];
                          const cpes = svc.cpe || [];
                          return (
                            <tr
                              key={`${host.ip}-${svc.protocol}-${svc.port}`}
                              className="align-top hover:bg-slate-50/70 dark:hover:bg-slate-800/25"
                            >
                              <td className="whitespace-nowrap px-5 py-3 font-mono font-semibold text-slate-900 dark:text-slate-100">
                                {svc.port}/{svc.protocol}
                                <span className="ml-2 rounded bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-300">
                                  {svc.state}
                                </span>
                              </td>
                              <td className="px-5 py-3">
                                <span className="font-medium text-slate-800 dark:text-slate-200">
                                  {svc.service || "unknown"}
                                </span>
                                {svc.nmap_guess && (
                                  <div className="mt-0.5 text-[10px] text-slate-500">
                                    nmap guess: {svc.nmap_guess}
                                  </div>
                                )}
                              </td>
                              <td className="px-5 py-3">
                                <div className="text-slate-800 dark:text-slate-200">
                                  {[svc.product, svc.version].filter(Boolean).join(" ") ||
                                    "—"}
                                </div>
                                {svc.product_source && (
                                  <div className="mt-0.5 text-[10px] text-slate-500">
                                    source: {svc.product_source}
                                  </div>
                                )}
                              </td>
                              <td className="px-5 py-3">
                                {svc.http ? (
                                  <div className="space-y-1">
                                    <div className="flex flex-wrap items-center gap-1.5">
                                      {svc.http.status_code != null && (
                                        <span className="rounded bg-cyan-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-cyan-700 dark:bg-cyan-500/10 dark:text-cyan-300">
                                          HTTP {svc.http.status_code}
                                        </span>
                                      )}
                                      {svc.http.url && (
                                        <a
                                          href={svc.http.url}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="inline-flex items-center gap-1 font-mono text-[11px] text-cyan-700 hover:underline dark:text-cyan-400"
                                        >
                                          <span className="max-w-[180px] truncate">
                                            {svc.http.url}
                                          </span>
                                          <ExternalLink className="h-3 w-3 shrink-0" />
                                        </a>
                                      )}
                                    </div>
                                    {svc.http.title && (
                                      <div className="text-[11px] text-slate-600 dark:text-slate-400">
                                        {svc.http.title}
                                      </div>
                                    )}
                                    {techs.length > 0 && (
                                      <div className="flex flex-wrap gap-1 pt-0.5">
                                        {techs.slice(0, 6).map((tech, i) => (
                                          <span
                                            key={`${tech.name}-${i}`}
                                            className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                                          >
                                            {tech.name}
                                            {tech.version ? ` ${tech.version}` : ""}
                                          </span>
                                        ))}
                                      </div>
                                    )}
                                    {svc.http.error && (
                                      <div className="text-[10px] text-red-500">
                                        {svc.http.error}
                                      </div>
                                    )}
                                  </div>
                                ) : (
                                  <span className="text-slate-400">—</span>
                                )}
                              </td>
                              <td className="px-5 py-3">
                                {cpes.length > 0 ? (
                                  <div className="flex flex-wrap gap-1">
                                    {cpes.map((cpe) => (
                                      <code
                                        key={cpe}
                                        className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-700 dark:bg-slate-800 dark:text-slate-300"
                                      >
                                        {cpe}
                                      </code>
                                    ))}
                                  </div>
                                ) : (
                                  <span className="text-slate-400">—</span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Collapsible raw JSON */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800/80 dark:bg-[#0b1326]">
        <button
          type="button"
          onClick={() => setShowRawJson((prev) => !prev)}
          className="flex w-full items-center justify-between px-5 py-3.5 text-left text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:text-slate-300 dark:hover:bg-slate-800/40"
        >
          <span>Raw Scan Result JSON</span>
          {showRawJson ? (
            <ChevronDown className="h-4 w-4" />
          ) : (
            <ChevronRight className="h-4 w-4" />
          )}
        </button>
        {showRawJson && (
          <pre className="max-h-96 overflow-auto border-t border-slate-200 bg-slate-950 p-4 font-mono text-xs text-slate-300 dark:border-slate-800">
            {JSON.stringify(result, null, 2)}
          </pre>
        )}
      </div>
    </div>
  );
}
