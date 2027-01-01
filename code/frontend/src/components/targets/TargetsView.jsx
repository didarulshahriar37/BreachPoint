"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { toast } from "react-toastify";
import {
  Crosshair,
  Globe,
  Link2,
  Loader2,
  Network,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from "lucide-react";
import TargetModal from "@/components/targets/TargetModal";
import { apiFetch } from "@/lib/api";

const TYPE_META = {
  ip: {
    label: "IP",
    icon: Server,
    className:
      "bg-sky-50 text-sky-700 ring-sky-600/20 dark:bg-sky-500/10 dark:text-sky-300 dark:ring-sky-400/25",
  },
  url: {
    label: "URL",
    icon: Link2,
    className:
      "bg-cyan-50 text-cyan-700 ring-cyan-600/20 dark:bg-cyan-500/10 dark:text-cyan-300 dark:ring-cyan-400/25",
  },
  hostname: {
    label: "Hostname",
    icon: Globe,
    className:
      "bg-indigo-50 text-indigo-700 ring-indigo-600/20 dark:bg-indigo-500/10 dark:text-indigo-300 dark:ring-indigo-400/25",
  },
  network: {
    label: "CIDR",
    icon: Network,
    className:
      "bg-violet-50 text-violet-700 ring-violet-600/20 dark:bg-violet-500/10 dark:text-violet-300 dark:ring-violet-400/25",
  },
};

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export default function TargetsView() {
  const [targets, setTargets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [searchQuery, setSearchQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [authFilter, setAuthFilter] = useState("all");

  const [modalOpen, setModalOpen] = useState(false);
  const [editingTarget, setEditingTarget] = useState(null);
  const [saving, setSaving] = useState(false);

  const [togglingId, setTogglingId] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deleting, setDeleting] = useState(false);

  const loadTargets = useCallback(async ({ silent = false } = {}) => {
    if (silent) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    try {
      const data = await apiFetch("/targets");
      setTargets(Array.isArray(data) ? data : []);
    } catch (err) {
      toast.error(err?.message || "Failed to load targets.");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    let active = true;

    async function fetchInitialTargets() {
      try {
        const data = await apiFetch("/targets");
        if (!active) return;
        setTargets(Array.isArray(data) ? data : []);
      } catch (err) {
        if (!active) return;
        toast.error(err?.message || "Failed to load targets.");
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchInitialTargets();
    return () => {
      active = false;
    };
  }, []);

  const stats = useMemo(() => {
    const total = targets.length;
    const authorized = targets.filter((t) => t.authorized).length;
    const unauthorized = total - authorized;
    const networks = targets.filter((t) => t.type === "network").length;
    return { total, authorized, unauthorized, networks };
  }, [targets]);

  const filteredTargets = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return targets.filter((target) => {
      if (typeFilter !== "all" && target.type !== typeFilter) {
        return false;
      }
      if (authFilter === "authorized" && !target.authorized) {
        return false;
      }
      if (authFilter === "unauthorized" && target.authorized) {
        return false;
      }
      if (query) {
        const matchesLabel = (target.label || "").toLowerCase().includes(query);
        const matchesValue = (target.value || "").toLowerCase().includes(query);
        if (!matchesLabel && !matchesValue) {
          return false;
        }
      }
      return true;
    });
  }, [targets, searchQuery, typeFilter, authFilter]);

  const openCreateModal = () => {
    setEditingTarget(null);
    setModalOpen(true);
  };

  const openEditModal = (target) => {
    setEditingTarget(target);
    setModalOpen(true);
  };

  const closeModal = () => {
    setModalOpen(false);
    setEditingTarget(null);
  };

  const handleSaveTarget = async (payload) => {
    setSaving(true);
    try {
      if (editingTarget) {
        const updated = await apiFetch(`/targets/${editingTarget.id}`, {
          method: "PUT",
          body: JSON.stringify(payload),
        });
        setTargets((prev) =>
          prev.map((item) => (item.id === updated.id ? updated : item))
        );
        toast.success(`Updated "${updated.label}".`);
      } else {
        const created = await apiFetch("/targets", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        setTargets((prev) => [created, ...prev]);
        toast.success(`Added target "${created.label}".`);
      }
      closeModal();
    } catch (err) {
      toast.error(err?.message || "Failed to save target.");
      throw err;
    } finally {
      setSaving(false);
    }
  };

  const handleToggleAuthorized = async (target) => {
    setTogglingId(target.id);
    try {
      const updated = await apiFetch(`/targets/${target.id}`, {
        method: "PUT",
        body: JSON.stringify({ authorized: !target.authorized }),
      });
      setTargets((prev) =>
        prev.map((item) => (item.id === updated.id ? updated : item))
      );
      toast.success(
        updated.authorized
          ? `"${updated.label}" marked as authorized.`
          : `"${updated.label}" marked as unauthorized.`
      );
    } catch (err) {
      toast.error(err?.message || "Failed to update authorization.");
    } finally {
      setTogglingId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await apiFetch(`/targets/${deleteTarget.id}`, { method: "DELETE" });
      setTargets((prev) => prev.filter((item) => item.id !== deleteTarget.id));
      toast.success(`Deleted "${deleteTarget.label}".`);
      setDeleteTarget(null);
    } catch (err) {
      toast.error(err?.message || "Failed to delete target.");
    } finally {
      setDeleting(false);
    }
  };

  const statCards = [
    {
      label: "Total Targets",
      value: stats.total,
      icon: Crosshair,
      color: "text-cyan-600 dark:text-cyan-400",
    },
    {
      label: "Authorized",
      value: stats.authorized,
      icon: ShieldCheck,
      color: "text-emerald-600 dark:text-emerald-400",
    },
    {
      label: "Unauthorized",
      value: stats.unauthorized,
      icon: ShieldOff,
      color: "text-amber-600 dark:text-amber-400",
    },
    {
      label: "CIDR Ranges",
      value: stats.networks,
      icon: Network,
      color: "text-sky-600 dark:text-sky-400",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header row */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            Authorized Target Registry
          </h2>
          <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-400">
            Add, validate, and manage IPs, domains, URLs, and CIDR scopes allowed
            for assessment.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => loadTargets({ silent: true })}
            disabled={refreshing || loading}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-60 dark:border-slate-700/80 dark:bg-[#0b1326] dark:text-slate-200 dark:hover:bg-slate-800/70"
          >
            <RefreshCw
              className={`h-4 w-4 ${refreshing ? "animate-spin" : ""}`}
              strokeWidth={1.8}
            />
            <span className="hidden sm:inline">Refresh</span>
          </button>

          <button
            type="button"
            onClick={openCreateModal}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-cyan-700 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
          >
            <Plus className="h-4 w-4" strokeWidth={2} />
            <span>Add Target</span>
          </button>
        </div>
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

      {/* Filter toolbar */}
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 sm:flex-row sm:items-center dark:border-slate-800/80 dark:bg-[#0b1326]">
        <div className="relative flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400 dark:text-slate-500"
            strokeWidth={1.8}
          />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by label or target value..."
            className="w-full rounded-lg border border-slate-300 bg-slate-50 py-2 pl-9 pr-3 text-sm text-slate-900 placeholder:text-slate-400 outline-none transition-colors focus:border-cyan-600 focus:ring-2 focus:ring-cyan-600/20 dark:border-slate-700/80 dark:bg-[#060b19] dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-cyan-400 dark:focus:ring-cyan-400/20"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Filter by target type"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-sm text-slate-700 outline-none focus:border-cyan-600 dark:border-slate-700/80 dark:bg-[#060b19] dark:text-slate-200 dark:focus:border-cyan-400"
          >
            <option value="all">All Types</option>
            <option value="url">URL</option>
            <option value="ip">IP</option>
            <option value="hostname">Hostname</option>
            <option value="network">CIDR</option>
          </select>

          <select
            aria-label="Filter by authorization status"
            value={authFilter}
            onChange={(e) => setAuthFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 text-sm text-slate-700 outline-none focus:border-cyan-600 dark:border-slate-700/80 dark:bg-[#060b19] dark:text-slate-200 dark:focus:border-cyan-400"
          >
            <option value="all">All Status</option>
            <option value="authorized">Authorized</option>
            <option value="unauthorized">Unauthorized</option>
          </select>
        </div>
      </div>

      {/* Targets table */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800/80 dark:bg-[#0b1326]">
        {loading ? (
          <div className="flex flex-col items-center justify-center gap-2 py-16 text-sm text-slate-500 dark:text-slate-400">
            <Loader2 className="h-6 w-6 animate-spin text-cyan-500" />
            <span>Loading targets...</span>
          </div>
        ) : targets.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
            <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-600 ring-1 ring-cyan-500/20 dark:text-cyan-400">
              <Crosshair className="h-6 w-6" strokeWidth={1.8} />
            </div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              No targets registered yet
            </h3>
            <p className="mt-1 max-w-sm text-sm text-slate-500 dark:text-slate-400">
              Add your first IP, domain, URL, or lab CIDR range to begin running assessments.
            </p>
            <button
              type="button"
              onClick={openCreateModal}
              className="mt-5 inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-cyan-700 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
            >
              <Plus className="h-4 w-4" strokeWidth={2} />
              <span>Add First Target</span>
            </button>
          </div>
        ) : filteredTargets.length === 0 ? (
          <div className="px-6 py-14 text-center">
            <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
              No targets match your current search or filters.
            </p>
            <button
              type="button"
              onClick={() => {
                setSearchQuery("");
                setTypeFilter("all");
                setAuthFilter("all");
              }}
              className="mt-3 text-sm font-medium text-cyan-700 hover:underline dark:text-cyan-400"
            >
              Clear filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:border-slate-800/80 dark:bg-[#081022] dark:text-slate-400">
                <tr>
                  <th className="px-5 py-3.5">Label</th>
                  <th className="px-5 py-3.5">Target Value</th>
                  <th className="px-5 py-3.5">Type</th>
                  <th className="px-5 py-3.5">Authorization</th>
                  <th className="px-5 py-3.5">Added</th>
                  <th className="px-5 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/70">
                {filteredTargets.map((target) => {
                  const meta = TYPE_META[target.type] || {
                    label: target.type || "Unknown",
                    icon: Globe,
                    className:
                      "bg-slate-100 text-slate-700 ring-slate-300 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-700",
                  };
                  const TypeIcon = meta.icon;
                  const isToggling = togglingId === target.id;

                  return (
                    <tr
                      key={target.id}
                      className="transition-colors hover:bg-slate-50/80 dark:hover:bg-slate-800/30"
                    >
                      <td className="px-5 py-3.5 font-medium text-slate-900 dark:text-slate-100">
                        {target.label}
                      </td>
                      <td className="px-5 py-3.5 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {target.value}
                      </td>
                      <td className="px-5 py-3.5">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${meta.className}`}
                        >
                          <TypeIcon className="h-3 w-3" strokeWidth={2} />
                          {meta.label}
                        </span>
                      </td>
                      <td className="px-5 py-3.5">
                        <button
                          type="button"
                          disabled={isToggling}
                          onClick={() => handleToggleAuthorized(target)}
                          title="Click to toggle authorization"
                          className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset transition-opacity disabled:opacity-60 ${
                            target.authorized
                              ? "bg-emerald-50 text-emerald-700 ring-emerald-600/20 hover:opacity-80 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/25"
                              : "bg-amber-50 text-amber-700 ring-amber-600/20 hover:opacity-80 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/25"
                          }`}
                        >
                          {isToggling ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : target.authorized ? (
                            <ShieldCheck className="h-3 w-3" strokeWidth={2} />
                          ) : (
                            <ShieldOff className="h-3 w-3" strokeWidth={2} />
                          )}
                          {target.authorized ? "Authorized" : "Unauthorized"}
                        </button>
                      </td>
                      <td className="whitespace-nowrap px-5 py-3.5 text-xs text-slate-500 dark:text-slate-400">
                        {formatDate(target.created_at)}
                      </td>
                      <td className="px-5 py-3.5">
                        <div className="flex items-center justify-end gap-1.5">
                          {target.authorized ? (
                            <Link
                              href={`/assessments?target_id=${target.id}`}
                              title="Start assessment"
                              className="inline-flex items-center gap-1 rounded-lg bg-cyan-50 px-2.5 py-1.5 text-xs font-medium text-cyan-700 ring-1 ring-inset ring-cyan-600/20 transition-colors hover:bg-cyan-100 dark:bg-cyan-500/10 dark:text-cyan-300 dark:ring-cyan-400/25 dark:hover:bg-cyan-500/20"
                            >
                              <Play className="h-3 w-3" strokeWidth={2} />
                              <span>Scan</span>
                            </Link>
                          ) : (
                            <span
                              title="Authorize this target to start scanning"
                              className="inline-flex cursor-not-allowed items-center gap-1 rounded-lg bg-slate-100 px-2.5 py-1.5 text-xs font-medium text-slate-400 dark:bg-slate-800/60 dark:text-slate-600"
                            >
                              <Play className="h-3 w-3" strokeWidth={2} />
                              <span>Scan</span>
                            </span>
                          )}

                          <button
                            type="button"
                            onClick={() => openEditModal(target)}
                            title="Edit target"
                            aria-label={`Edit ${target.label}`}
                            className="rounded-lg p-1.5 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
                          >
                            <Pencil className="h-4 w-4" strokeWidth={1.8} />
                          </button>

                          <button
                            type="button"
                            onClick={() => setDeleteTarget(target)}
                            title="Delete target"
                            aria-label={`Delete ${target.label}`}
                            className="rounded-lg p-1.5 text-red-500 transition-colors hover:bg-red-50 hover:text-red-700 dark:text-red-400 dark:hover:bg-red-500/10 dark:hover:text-red-300"
                          >
                            <Trash2 className="h-4 w-4" strokeWidth={1.8} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Add / Edit modal */}
      {modalOpen && (
        <TargetModal
          key={editingTarget ? `edit-${editingTarget.id}` : "create"}
          isOpen={modalOpen}
          initialTarget={editingTarget}
          submitting={saving}
          onClose={closeModal}
          onSubmit={handleSaveTarget}
        />
      )}

      {/* Delete confirmation modal */}
      {deleteTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-xs"
          onClick={() => {
            if (!deleting) setDeleteTarget(null);
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="delete-target-title"
            className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-[#0b1326]"
            onClick={(e) => e.stopPropagation()}
          >
            <h3
              id="delete-target-title"
              className="text-lg font-semibold text-slate-900 dark:text-slate-100"
            >
              Delete Target
            </h3>
            <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
              Are you sure you want to delete{" "}
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                {deleteTarget.label}
              </span>{" "}
              (<code className="font-mono text-xs">{deleteTarget.value}</code>)?
              Targets with existing scans cannot be deleted.
            </p>
            <div className="mt-5 flex items-center justify-end gap-2.5">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setDeleteTarget(null)}
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={handleConfirmDelete}
                className="inline-flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-red-700 disabled:opacity-60"
              >
                {deleting && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>Delete</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
