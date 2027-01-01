"use client";

import { useEffect, useState } from "react";
import { Loader2, ShieldCheck, X } from "lucide-react";

export default function TargetModal({
  isOpen,
  initialTarget,
  submitting,
  onClose,
  onSubmit,
}) {
  const isEdit = Boolean(initialTarget);
  const [label, setLabel] = useState(initialTarget?.label || "");
  const [value, setValue] = useState(initialTarget?.value || "");
  const [authorized, setAuthorized] = useState(Boolean(initialTarget?.authorized));
  const [error, setError] = useState("");

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (event) => {
      if (event.key === "Escape" && !submitting) {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, submitting, onClose]);

  if (!isOpen) {
    return null;
  }

  const handleFormSubmit = async (event) => {
    event.preventDefault();
    setError("");

    const trimmedLabel = label.trim();
    const trimmedValue = value.trim();

    if (!trimmedLabel) {
      setError("Label cannot be blank.");
      return;
    }
    if (!trimmedValue) {
      setError("Target value cannot be blank.");
      return;
    }

    try {
      await onSubmit({
        label: trimmedLabel,
        value: trimmedValue,
        authorized,
      });
    } catch (err) {
      setError(err?.message || "Failed to save target.");
    }
  };

  const inputClasses =
    "w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 outline-none transition-colors focus:border-cyan-600 focus:ring-2 focus:ring-cyan-600/20 disabled:opacity-60 dark:border-slate-700/80 dark:bg-[#060b19] dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-cyan-400 dark:focus:ring-cyan-400/20";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-xs"
      onClick={() => {
        if (!submitting) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="target-modal-title"
        className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-[#0b1326]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-5 flex items-center justify-between">
          <div>
            <h2
              id="target-modal-title"
              className="text-lg font-semibold text-slate-900 dark:text-slate-100"
            >
              {isEdit ? "Edit Target" : "Add New Target"}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Supports IPv4/IPv6, CIDR (up to 16 hosts), hostname, or HTTP(S) URL.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            aria-label="Close modal"
            className="rounded-lg p-1.5 text-slate-400 transition-colors hover:bg-slate-100 hover:text-slate-700 disabled:opacity-50 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-4 w-4" strokeWidth={1.8} />
          </button>
        </div>

        {error && (
          <div
            role="alert"
            className="mb-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300"
          >
            {error}
          </div>
        )}

        <form onSubmit={handleFormSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="target-label"
              className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Label
            </label>
            <input
              id="target-label"
              type="text"
              required
              maxLength={255}
              disabled={submitting}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder=""
              className={inputClasses}
            />
          </div>

          <div>
            <label
              htmlFor="target-value"
              className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Target Value
            </label>
            <input
              id="target-value"
              type="text"
              required
              maxLength={2048}
              disabled={submitting}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="e.g. http://website:3000 or 127.0.0.0"
              className={`${inputClasses} font-mono`}
            />
          </div>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5 transition-colors hover:border-cyan-500/40 dark:border-slate-800 dark:bg-[#060b19] dark:hover:border-cyan-400/30">
            <input
              type="checkbox"
              disabled={submitting}
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-300 text-cyan-600 focus:ring-cyan-500 dark:border-slate-600 dark:bg-slate-900"
            />
            <div className="flex flex-col">
              <span className="flex items-center gap-1.5 text-sm font-medium text-slate-800 dark:text-slate-200">
                <ShieldCheck className="h-4 w-4 text-cyan-600 dark:text-cyan-400" strokeWidth={1.8} />
                Authorized for scanning
              </span>
              <span className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Confirm you own or have explicit permission to assess this target.
                Unauthorized targets cannot be scanned.
              </span>
            </div>
          </label>

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-cyan-700 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-cyan-500 dark:text-slate-950 dark:hover:bg-cyan-400"
            >
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              <span>{isEdit ? "Save Changes" : "Add Target"}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
