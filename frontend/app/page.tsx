"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { ChangeEvent, DragEvent, ReactNode } from "react";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

type Severity = "critical" | "high" | "medium" | "low" | "info";

type Finding = {
  id: number;
  agent: string;
  severity: Severity;
  title: string;
  description: string | null;
  file_path: string | null;
  line_number: number | null;
  status?: string;
  fix_before?: string | null;
  fix_after?: string | null;
  fix_explanation?: string | null;
  fix_effort?: string | null;
};

type Chain = { id: number; title: string; description: string; severity: string; finding_ids: number[] };

type GeneratedTest = {
  id: number;
  finding_id: number | null;
  kind: string;
  framework: string;
  file_name: string;
  title: string;
  runnable: boolean;
  note: string | null;
  source: string;
  code: string;
};

type ProjectSummary = {
  id: number;
  name: string;
  status: string;
  current_stage?: string | null;
  source_url?: string | null;
  launch_score: number | null;
  created_at: string | null;
};

type Report = {
  project: { id: number; name: string; status: string; current_stage?: string | null; source_url?: string | null; created_at: string | null };
  launch_score: number | null;
  findings: Finding[];
  attack_chains: Chain[];
  generated_tests: number;
  summary: string;
};

/* ------------------------------------------------------------------ styling maps (full class names) */

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

const SEVERITY_STYLE: Record<Severity, { label: string; badge: string; dot: string }> = {
  critical: { label: "Critical", badge: "bg-red-50 text-red-700 ring-red-600/20", dot: "bg-red-500" },
  high: { label: "High", badge: "bg-orange-50 text-orange-700 ring-orange-600/20", dot: "bg-orange-500" },
  medium: { label: "Medium", badge: "bg-amber-50 text-amber-800 ring-amber-600/20", dot: "bg-amber-500" },
  low: { label: "Low", badge: "bg-sky-50 text-sky-700 ring-sky-600/20", dot: "bg-sky-500" },
  info: { label: "Info", badge: "bg-slate-100 text-slate-600 ring-slate-500/20", dot: "bg-slate-400" },
};

const AGENT_STYLE: Record<string, string> = {
  dependency: "bg-amber-50 text-amber-700 ring-amber-600/20",
  secrets: "bg-red-50 text-red-700 ring-red-600/20",
  recon: "bg-sky-50 text-sky-700 ring-sky-600/20",
  sast: "bg-violet-50 text-violet-700 ring-violet-600/20",
  spec: "bg-teal-50 text-teal-700 ring-teal-600/20",
  chain: "bg-rose-50 text-rose-700 ring-rose-600/20",
};

const SCAN_STAGES = [
  { key: "dependency", label: "Dependencies" },
  { key: "secrets", label: "Secrets" },
  { key: "recon", label: "Recon" },
  { key: "sast", label: "SAST review" },
  { key: "spec", label: "Spec check" },
  { key: "chain", label: "Attack chains" },
  { key: "testgen", label: "Test generation" },
  { key: "score", label: "Scoring" },
  { key: "remediation", label: "Remediation" },
] as const;

const KIND_STYLE: Record<string, string> = {
  auth: "bg-rose-50 text-rose-700 ring-rose-600/20",
  injection: "bg-violet-50 text-violet-700 ring-violet-600/20",
  other: "bg-slate-100 text-slate-600 ring-slate-500/20",
};

const FRAMEWORK_STYLE: Record<string, string> = {
  pytest: "bg-blue-50 text-blue-700 ring-blue-600/20",
  jest: "bg-fuchsia-50 text-fuchsia-700 ring-fuchsia-600/20",
};

const PILL = "inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset";

function sevStyle(sev: string) {
  return SEVERITY_STYLE[sev as Severity] ?? SEVERITY_STYLE.info;
}

function scoreTone(score: number | null) {
  if (score === null) {
    return { label: "Pending", stroke: "stroke-slate-300", text: "text-slate-500", chip: "bg-slate-100 text-slate-600 ring-slate-500/20" };
  }
  if (score <= 40) {
    return { label: "Not ready", stroke: "stroke-red-500", text: "text-red-600", chip: "bg-red-50 text-red-700 ring-red-600/20" };
  }
  if (score <= 70) {
    return { label: "Needs work", stroke: "stroke-amber-500", text: "text-amber-600", chip: "bg-amber-50 text-amber-700 ring-amber-600/20" };
  }
  return { label: "Launch ready", stroke: "stroke-green-500", text: "text-green-600", chip: "bg-green-50 text-green-700 ring-green-600/20" };
}

function statusChip(status: string) {
  if (status === "failed") return "bg-red-50 text-red-700 ring-red-600/20";
  if (status === "scanning") return "bg-amber-50 text-amber-700 ring-amber-600/20";
  return "bg-slate-100 text-slate-600 ring-slate-500/20";
}

/* ------------------------------------------------------------------ helpers */

function formatDate(iso: string | null) {
  if (!iso) return "";
  const date = new Date(/(Z|[+-]\d\d:?\d\d)$/.test(iso) ? iso : `${iso}Z`);
  return date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function formatSize(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

function specVerdict(f: Finding): { label: string; badge: string } | null {
  const description = f.description ?? "";
  if (/^Violated/i.test(description) || f.title.includes("documented as protected")) {
    return { label: "Violated", badge: "bg-red-50 text-red-700 ring-red-600/20" };
  }
  if (/^Not implemented/i.test(description) || f.title.includes("not implemented")) {
    return { label: "Not implemented", badge: "bg-amber-50 text-amber-800 ring-amber-600/20" };
  }
  return null;
}

function errorMessage(e: unknown, fallback: string) {
  if (e instanceof TypeError) return `Cannot reach the API at ${API}. Is the backend running?`;
  return e instanceof Error ? e.message : fallback;
}

/* ------------------------------------------------------------------ icons */

function Icon({ path, className = "h-5 w-5" }: { path: string; className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" className={className} aria-hidden="true">
      <path d={path} />
    </svg>
  );
}

const ICON = {
  shield: "M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z",
  warning: "M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z",
  link: "M13.19 8.688a4.5 4.5 0 011.242 7.244l-4.5 4.5a4.5 4.5 0 01-6.364-6.364l1.757-1.757m13.35-.622l1.757-1.757a4.5 4.5 0 00-6.364-6.364l-4.5 4.5a4.5 4.5 0 001.242 7.244",
  document: "M19.5 14.25v-2.625a3.375 3.375 0 00-3.375-3.375h-1.5A1.125 1.125 0 0113.5 7.125v-1.5a3.375 3.375 0 00-3.375-3.375H8.25m0 12.75h7.5m-7.5 3H12M10.5 2.25H5.625c-.621 0-1.125.504-1.125 1.125v17.25c0 .621.504 1.125 1.125 1.125h12.75c.621 0 1.125-.504 1.125-1.125V11.25a9 9 0 00-9-9z",
  beaker: "M9.75 3.104v5.714a2.25 2.25 0 01-.659 1.591L5 14.5M9.75 3.104c-.251.023-.501.05-.75.082m.75-.082a24.301 24.301 0 014.5 0m0 0v5.714c0 .597.237 1.17.659 1.591L19.8 15.3M14.25 3.104c.251.023.501.05.75.082M19.8 15.3l-1.57.393A9.065 9.065 0 0112 15a9.065 9.065 0 00-6.23-.693L5 14.5m14.8.8l1.402 1.402c1.232 1.232.65 3.318-1.067 3.611A48.309 48.309 0 0112 21c-2.773 0-5.491-.235-8.135-.687-1.718-.293-2.3-2.379-1.067-3.61L5 14.5",
  upload: "M12 16.5V9.75m0 0l3 3m-3-3l-3 3M6.75 19.5a4.5 4.5 0 01-1.41-8.775 5.25 5.25 0 0110.233-2.33 3 3 0 013.758 3.848A3.752 3.752 0 0118 19.5H6.75z",
  download: "M3 16.5v2.25A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75V16.5M16.5 12L12 16.5m0 0L7.5 12m4.5 4.5V3",
  chevron: "M8.25 4.5l7.5 7.5-7.5 7.5",
  clock: "M12 6v6h4.5m4.5 0a9 9 0 11-18 0 9 9 0 0118 0z",
  plus: "M12 4.5v15m7.5-7.5h-15",
  check: "M4.5 12.75l6 6 9-13.5",
  trash: "M14.74 9l-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 01-2.244 2.077H8.084a2.25 2.25 0 01-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 00-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 013.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 00-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 00-7.5 0",
  refresh: "M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0l3.181 3.183a8.25 8.25 0 0013.803-3.7M4.031 9.865a8.25 8.25 0 0113.803-3.7l3.181 3.182m0-4.991v4.99",
  copy: "M15.75 17.25v3.375c0 .621-.504 1.125-1.125 1.125h-9.75a1.125 1.125 0 01-1.125-1.125V7.875c0-.621.504-1.125 1.125-1.125H6.75a9.06 9.06 0 011.5.124m7.5 10.376h3.375c.621 0 1.125-.504 1.125-1.125V11.25c0-4.46-3.243-8.161-7.5-8.876a9.06 9.06 0 00-1.5-.124H9.375c-.621 0-1.125.504-1.125 1.125v3.5m7.5 10.375H9.375a1.125 1.125 0 01-1.125-1.125v-9.25m12 6.625v-1.875a3.375 3.375 0 00-3.375-3.375h-1.5a1.125 1.125 0 01-1.125-1.125v-1.5a3.375 3.375 0 00-3.375-3.375H9.75",
};

function Spinner({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <svg className={`animate-spin ${className}`} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" className="opacity-25" />
      <path d="M4 12a8 8 0 018-8" stroke="currentColor" strokeWidth="4" strokeLinecap="round" className="opacity-90" />
    </svg>
  );
}

/* ------------------------------------------------------------------ small components */

function SeverityBadge({ severity }: { severity: string }) {
  const s = sevStyle(severity);
  return (
    <span className={`${PILL} gap-1.5 ${s.badge}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} />
      {s.label}
    </span>
  );
}

function ScoreRing({ score }: { score: number | null }) {
  const tone = scoreTone(score);
  const radius = 72;
  const circumference = 2 * Math.PI * radius;
  const [shown, setShown] = useState(0);

  useEffect(() => {
    const id = requestAnimationFrame(() => setShown(score ?? 0));
    return () => cancelAnimationFrame(id);
  }, [score]);

  return (
    <div
      className="relative h-44 w-44 shrink-0"
      role="img"
      aria-label={`Launch readiness score ${score ?? "unavailable"} out of 100: ${tone.label}`}
    >
      <svg viewBox="0 0 180 180" className="h-full w-full -rotate-90">
        <circle cx="90" cy="90" r={radius} fill="none" strokeWidth="14" className="stroke-slate-100" />
        <circle
          cx="90"
          cy="90"
          r={radius}
          fill="none"
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={circumference * (1 - shown / 100)}
          className={`${tone.stroke} transition-[stroke-dashoffset] duration-1000 ease-out motion-reduce:transition-none`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`text-5xl font-bold tabular-nums ${tone.text}`}>{score ?? "–"}</span>
        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">out of 100</span>
      </div>
    </div>
  );
}

function StatCard({
  label,
  value,
  hint,
  icon,
  iconStyle,
}: {
  label: string;
  value: number;
  hint: string;
  icon: string;
  iconStyle: string;
}) {
  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm">
      <div className="flex items-center justify-between">
        <span className="text-sm font-medium text-slate-500">{label}</span>
        <span className={`flex h-8 w-8 items-center justify-center rounded-lg ${iconStyle}`}>
          <Icon path={icon} className="h-4 w-4" />
        </span>
      </div>
      <div className="mt-3 text-3xl font-semibold tabular-nums tracking-tight text-slate-900">{value}</div>
      <div className="mt-0.5 truncate text-xs text-slate-500">{hint}</div>
    </div>
  );
}

function Section({
  title,
  count,
  icon,
  action,
  children,
}: {
  title: string;
  count?: number;
  icon: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="rounded-2xl border border-slate-200 bg-white shadow-sm">
      <div className="flex flex-wrap items-center gap-3 border-b border-slate-100 px-5 py-4">
        <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-slate-100 text-slate-600">
          <Icon path={icon} className="h-4 w-4" />
        </span>
        <h2 className="text-base font-semibold text-slate-900">{title}</h2>
        {count !== undefined && (
          <span className="rounded-full bg-slate-100 px-2 py-0.5 text-xs font-semibold tabular-nums text-slate-600">{count}</span>
        )}
        {action && <div className="ml-auto">{action}</div>}
      </div>
      {children}
    </section>
  );
}

function EmptyState({ children }: { children: ReactNode }) {
  return (
    <div className="flex items-center gap-3 px-5 py-6 text-sm text-slate-500">
      <span className="flex h-7 w-7 items-center justify-center rounded-full bg-green-50 text-green-600">
        <Icon path={ICON.check} className="h-4 w-4" />
      </span>
      {children}
    </div>
  );
}

function CodeBlock({ code }: { code: string }) {
  return (
    <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-900 p-4 text-xs leading-relaxed text-slate-100">{code}</pre>
  );
}

const EFFORT_STYLE: Record<string, string> = {
  trivial: "bg-green-50 text-green-700 ring-green-600/20",
  low: "bg-sky-50 text-sky-700 ring-sky-600/20",
  medium: "bg-amber-50 text-amber-700 ring-amber-600/20",
  high: "bg-red-50 text-red-700 ring-red-600/20",
};

const FINDING_STATUS_LABEL: Record<string, string> = {
  open: "Open",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  resolved: "Resolved",
};

function FindingRow({
  f,
  onStatusChange,
  updating,
}: {
  f: Finding;
  onStatusChange: (findingId: number, nextStatus: string) => void;
  updating?: boolean;
}) {
  const [showFix, setShowFix] = useState(false);
  const [copied, setCopied] = useState(false);
  const hasFix = Boolean(f.fix_before && f.fix_after);
  const status = f.status || "open";
  const dismissed = status !== "open";

  function copyFix() {
    if (!f.fix_after) return;
    navigator.clipboard?.writeText(f.fix_after);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <li id={`finding-${f.id}`} className={dismissed ? "bg-slate-50/50 opacity-65" : undefined}>
      <details className="group">
        <summary className="flex cursor-pointer list-none items-start gap-3 px-5 py-3 hover:bg-slate-50 [&::-webkit-details-marker]:hidden">
          <Icon
            path={ICON.chevron}
            className="mt-1 h-4 w-4 shrink-0 text-slate-400 transition-transform group-open:rotate-90"
          />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={f.severity} />
              <span className={`font-medium text-slate-900 ${dismissed ? "line-through" : ""}`}>{f.title}</span>
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span className={`${PILL} ${AGENT_STYLE[f.agent] ?? "bg-slate-100 text-slate-600 ring-slate-500/20"}`}>{f.agent}</span>
              {f.file_path && (
                <span className="font-mono">
                  {f.file_path}
                  {f.line_number ? `:${f.line_number}` : ""}
                </span>
              )}
              <span className="text-slate-400">#{f.id}</span>
            </div>
          </div>
          {f.severity !== "info" && (
            <div onClick={(e) => e.preventDefault()} className="shrink-0">
              <select
                aria-label={`Triage status for finding #${f.id}`}
                value={status}
                disabled={updating}
                onChange={(e) => onStatusChange(f.id, e.target.value)}
                className="rounded-md border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 shadow-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 disabled:opacity-50"
              >
                {Object.entries(FINDING_STATUS_LABEL).map(([val, label]) => (
                  <option key={val} value={val}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
          )}
        </summary>
        <div className="border-t border-slate-100 bg-slate-50 px-5 py-3 pl-12 text-sm leading-relaxed text-slate-600">
          {f.description || "No description provided."}
        </div>
      </details>
      {hasFix && (
        <div className="border-t border-slate-100 px-5 py-2 pl-12">
          <button
            type="button"
            onClick={() => setShowFix((open) => !open)}
            aria-expanded={showFix}
            className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs font-semibold text-indigo-600 hover:bg-indigo-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-600"
          >
            <Icon path={ICON.chevron} className={`h-3.5 w-3.5 transition-transform ${showFix ? "rotate-90" : ""}`} />
            {showFix ? "Hide Fix" : "Show Fix"}
          </button>
          {showFix && (
            <div className="mt-2 space-y-3 pb-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">Suggested fix</span>
                {f.fix_effort && (
                  <span className={`${PILL} ${EFFORT_STYLE[f.fix_effort] ?? "bg-slate-100 text-slate-600 ring-slate-500/20"}`}>
                    effort: {f.fix_effort}
                  </span>
                )}
                <span className="text-xs text-slate-400">AI-generated, review before applying</span>
                <button
                  type="button"
                  onClick={copyFix}
                  className="ml-auto inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  <Icon path={copied ? ICON.check : ICON.copy} className="h-3.5 w-3.5" />
                  {copied ? "Copied" : "Copy fix"}
                </button>
              </div>
              <div>
                <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-red-600">Before (vulnerable)</div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-red-200 border-l-4 border-l-red-500 bg-red-50 px-3 py-2 font-mono text-xs leading-relaxed text-red-900">
                  {f.fix_before}
                </pre>
              </div>
              <div>
                <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-green-700">After (fixed)</div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-green-200 border-l-4 border-l-green-500 bg-green-50 px-3 py-2 font-mono text-xs leading-relaxed text-green-900">
                  {f.fix_after}
                </pre>
              </div>
              {f.fix_explanation && <p className="text-sm leading-relaxed text-slate-700">{f.fix_explanation}</p>}
            </div>
          )}
        </div>
      )}
    </li>
  );
}

/* ------------------------------------------------------------------ page */

export default function Home() {
  const [projects, setProjects] = useState<ProjectSummary[]>([]);
  const [activeId, setActiveId] = useState<number | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [tests, setTests] = useState<GeneratedTest[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [dragging, setDragging] = useState(false);
  const [mode, setMode] = useState<"zip" | "github">("zip");
  const [githubUrl, setGithubUrl] = useState("");
  const [githubName, setGithubName] = useState("");
  const [githubError, setGithubError] = useState<string | null>(null);
  const autoName = useRef("");
  const [scanLabel, setScanLabel] = useState("");
  const [scanStage, setScanStage] = useState<string>("queued");
  const [scanMessage, setScanMessage] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [loadingReport, setLoadingReport] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [findingSearch, setFindingSearch] = useState("");
  const [agentFilter, setAgentFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [updatingFindingId, setUpdatingFindingId] = useState<number | null>(null);
  const loadSeq = useRef(0);

  const refreshProjects = useCallback(async () => {
    try {
      const res = await fetch(`${API}/projects`);
      if (res.ok) setProjects(await res.json());
    } catch {
      /* the sidebar simply stays empty if the API is down; scanning reports the error */
    }
  }, []);

  const loadReport = useCallback(async (id: number) => {
    const seq = ++loadSeq.current;
    setActiveId(id);
    setLoadingReport(true);
    setError(null);
    try {
      const [reportRes, testsRes] = await Promise.all([
        fetch(`${API}/projects/${id}/report`),
        fetch(`${API}/projects/${id}/tests`),
      ]);
      if (!reportRes.ok) throw new Error(`Could not load the report (${reportRes.status})`);
      const nextReport: Report = await reportRes.json();
      const nextTests: GeneratedTest[] = testsRes.ok ? await testsRes.json() : [];
      if (seq !== loadSeq.current) return;
      if (nextReport.project.status === "scanning" || nextReport.project.status === "pending") {
        setScanLabel(nextReport.project.name);
        setScanStage(nextReport.project.current_stage ?? "queued");
        setScanMessage(null);
        setElapsed(0);
        setScanning(true);
        const finalStatus = await waitForScanCompletion(id);
        if (seq !== loadSeq.current) return;
        const [doneReportRes, doneTestsRes] = await Promise.all([
          fetch(`${API}/projects/${id}/report`),
          fetch(`${API}/projects/${id}/tests`),
        ]);
        if (doneReportRes.ok) setReport(await doneReportRes.json());
        if (doneTestsRes.ok) setTests(await doneTestsRes.json());
        setScanning(false);
        refreshProjects();
        if (finalStatus === "failed") setError("The scan did not complete. Check the backend log for details.");
        return;
      }
      setReport(nextReport);
      setTests(nextTests);
    } catch (e) {
      if (seq !== loadSeq.current) return;
      setReport(null);
      setTests([]);
      setError(errorMessage(e, "Could not load the report"));
    } finally {
      if (seq === loadSeq.current) setLoadingReport(false);
    }
  }, []);

  useEffect(() => {
    refreshProjects();
  }, [refreshProjects]);

  useEffect(() => {
    if (!scanning) return;
    const timer = setInterval(() => setElapsed((s) => s + 1), 1000);
    return () => clearInterval(timer);
  }, [scanning]);

  function acceptFile(candidate: File | undefined) {
    if (!candidate) return;
    if (!candidate.name.toLowerCase().endsWith(".zip")) {
      setError("Please choose a .zip archive of your project.");
      return;
    }
    setError(null);
    setFile(candidate);
    setName((current) => current || candidate.name.replace(/\.zip$/i, ""));
  }

  function onDrop(e: DragEvent<HTMLLabelElement>) {
    e.preventDefault();
    setDragging(false);
    if (!scanning) acceptFile(e.dataTransfer.files?.[0]);
  }

  function repoFromUrl(value: string): string | null {
    const match = value.trim().match(/^https:\/\/github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[/?#].*)?$/);
    return match ? match[2] : null;
  }

  function onGithubUrlChange(value: string) {
    setGithubUrl(value);
    setGithubError(null);
    const repo = repoFromUrl(value) ?? "";
    // keep the name in step with the URL until the user types their own
    setGithubName((current) => (!current || current === autoName.current ? repo : current));
    autoName.current = repo;
  }

  function waitForScanCompletion(projectId: number): Promise<string> {
    return new Promise((resolve) => {
      let settled = false;
      let es: EventSource | null = null;
      let pollTimer: ReturnType<typeof setInterval> | null = null;

      const finish = (finalStatus: string) => {
        if (settled) return;
        settled = true;
        es?.close();
        if (pollTimer) clearInterval(pollTimer);
        resolve(finalStatus);
      };

      const startPolling = () => {
        if (pollTimer || settled) return;
        pollTimer = setInterval(async () => {
          try {
            const res = await fetch(`${API}/projects/${projectId}`);
            if (!res.ok) return;
            const p = await res.json();
            if (p.current_stage) setScanStage(p.current_stage);
            if (p.progress_message) setScanMessage(p.progress_message);
            if (p.status === "complete" || p.status === "failed") finish(p.status);
          } catch {
            /* ignore transient poll error */
          }
        }, 2000);
      };

      try {
        es = new EventSource(`${API}/projects/${projectId}/events`);
        es.onmessage = (ev) => {
          try {
            const data = JSON.parse(ev.data);
            if (data.stage) setScanStage(data.stage);
            if (data.message !== undefined) setScanMessage(data.message);
            if (data.status === "complete" || data.status === "failed") finish(data.status);
          } catch {
            /* ignore malformed heartbeat */
          }
        };
        es.onerror = () => {
          es?.close();
          startPolling();
        };
      } catch {
        startPolling();
      }
    });
  }

  async function scanGithub() {
    if (scanning) return;
    const repo = repoFromUrl(githubUrl);
    if (!repo) {
      setGithubError("Please enter a valid GitHub repository URL");
      return;
    }
    const scanName = githubName.trim() || repo;
    loadSeq.current++;
    setScanLabel(scanName);
    setScanStage("queued");
    setScanMessage("Downloading repository...");
    setScanning(true);
    setElapsed(0);
    setError(null);
    setGithubError(null);
    setActiveId(null);
    setReport(null);
    setTests([]);
    try {
      const res = await fetch(`${API}/projects/github`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ github_url: githubUrl.trim(), name: scanName }),
      });
      if (!res.ok) throw new Error((await res.json().catch(() => null))?.detail ?? `Scan failed (${res.status})`);
      const data: { project_id: number; status: string } = await res.json();
      const finalStatus = await waitForScanCompletion(data.project_id);
      await Promise.all([refreshProjects(), loadReport(data.project_id)]);
      setGithubUrl("");
      setGithubName("");
      autoName.current = "";
      if (finalStatus === "failed") setError("The scan did not complete. Check the backend log for details.");
    } catch (e) {
      setError(errorMessage(e, "Scan failed"));
    } finally {
      setScanning(false);
    }
  }

  function newScan() {
    loadSeq.current++;
    setActiveId(null);
    setReport(null);
    setTests([]);
    setFile(null);
    setName("");
    setGithubUrl("");
    setGithubName("");
    setGithubError(null);
    autoName.current = "";
    setError(null);
    setLoadingReport(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  async function analyze() {
    if (!file || scanning) return;
    const scanName = name.trim() || file.name.replace(/\.zip$/i, "");
    loadSeq.current++;
    setScanLabel(scanName);
    setScanStage("queued");
    setScanMessage("Uploading and extracting archive...");
    setScanning(true);
    setElapsed(0);
    setError(null);
    setActiveId(null);
    setReport(null);
    setTests([]);
    try {
      const body = new FormData();
      body.append("file", file);
      body.append("name", scanName);
      const res = await fetch(`${API}/projects`, { method: "POST", body });
      if (!res.ok) throw new Error((await res.json().catch(() => null))?.detail ?? `Scan failed (${res.status})`);
      const data: { project_id: number; status: string } = await res.json();
      const finalStatus = await waitForScanCompletion(data.project_id);
      await Promise.all([refreshProjects(), loadReport(data.project_id)]);
      setFile(null);
      setName("");
      if (finalStatus === "failed") setError("The scan did not complete. Check the backend log for details.");
    } catch (e) {
      setError(errorMessage(e, "Scan failed"));
    } finally {
      setScanning(false);
    }
  }

  async function deleteProject(id: number) {
    try {
      const res = await fetch(`${API}/projects/${id}`, { method: "DELETE" });
      if (!res.ok) throw new Error(`Could not delete scan (${res.status})`);
      setProjects((prev) => prev.filter((p) => p.id !== id));
      if (activeId === id) {
        setActiveId(null);
        setReport(null);
        setTests([]);
      }
    } catch (e) {
      setError(errorMessage(e, "Could not delete scan"));
    }
  }

  async function rescanProject(id: number, label: string) {
    if (scanning) return;
    loadSeq.current++;
    setScanLabel(label);
    setScanStage("queued");
    setScanMessage("Starting re-scan...");
    setScanning(true);
    setElapsed(0);
    setError(null);
    setReport(null);
    setTests([]);
    try {
      const res = await fetch(`${API}/projects/${id}/rescan`, { method: "POST" });
      if (!res.ok) throw new Error((await res.json().catch(() => null))?.detail ?? `Re-scan failed (${res.status})`);
      const finalStatus = await waitForScanCompletion(id);
      await Promise.all([refreshProjects(), loadReport(id)]);
      if (finalStatus === "failed") setError("The scan did not complete. Check the backend log for details.");
    } catch (e) {
      setError(errorMessage(e, "Re-scan failed"));
    } finally {
      setScanning(false);
    }
  }

  async function updateFindingStatus(findingId: number, nextStatus: string) {
    if (!report) return;
    setUpdatingFindingId(findingId);
    try {
      const res = await fetch(`${API}/projects/${report.project.id}/findings/${findingId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: nextStatus }),
      });
      if (!res.ok) throw new Error(`Could not update finding (${res.status})`);
      const data: { finding: Finding; launch_score: number } = await res.json();
      setReport((prev) =>
        prev
          ? {
              ...prev,
              launch_score: data.launch_score,
              findings: prev.findings.map((f) => (f.id === findingId ? data.finding : f)),
            }
          : prev,
      );
      setProjects((prev) =>
        prev.map((p) => (p.id === report.project.id ? { ...p, launch_score: data.launch_score } : p)),
      );
    } catch (e) {
      setError(errorMessage(e, "Could not update finding status"));
    } finally {
      setUpdatingFindingId(null);
    }
  }

  const findings = report?.findings ?? [];
  const issues = findings.filter((f) => f.severity !== "info" && (f.status || "open") === "open");
  const hasPatches = findings.some((f) => (f.status || "open") === "open" && f.fix_before && f.fix_after);
  const filteredFindings = findings.filter((f) => {
    if (agentFilter !== "all" && f.agent !== agentFilter) return false;
    const st = f.status || "open";
    if (statusFilter === "open" && st !== "open") return false;
    if (statusFilter === "dismissed" && st === "open") return false;
    if (findingSearch.trim()) {
      const q = findingSearch.trim().toLowerCase();
      const hay = `${f.title} ${f.file_path ?? ""} ${f.description ?? ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  const specFindings = findings.filter((f) => f.agent === "spec" && f.severity !== "info" && (f.status || "open") === "open");
  const specNotes = findings.filter((f) => f.agent === "spec" && f.severity === "info");
  const chains = report?.attack_chains ?? [];
  const findingsById = new Map(findings.map((f) => [f.id, f]));
  const tone = scoreTone(report?.launch_score ?? null);
  const countBy = (sev: Severity) => findings.filter((f) => f.severity === sev && (f.status || "open") === "open").length;

  return (
    <div className="min-h-screen bg-slate-50 font-[family-name:var(--font-geist-sans)] text-slate-900">
      {/* header */}
      <header className="border-b border-slate-800 bg-slate-900">
        <div className="mx-auto flex max-w-7xl items-center gap-4 px-6 py-5">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-indigo-500 text-white shadow-lg shadow-indigo-500/30">
            <Icon path={ICON.shield} className="h-6 w-6" />
          </span>
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-white">Aegis Swarm</h1>
            <p className="text-sm text-slate-400">AI-powered security testing for startups</p>
          </div>
          <div className="ml-auto hidden items-center gap-2 md:flex">
            {["Deps", "Secrets", "Recon", "SAST", "Spec", "Chains", "Tests"].map((agent) => (
              <span key={agent} className="rounded-full bg-slate-800 px-3 py-1 text-xs font-medium text-slate-300 ring-1 ring-inset ring-slate-700">
                {agent}
              </span>
            ))}
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-7xl gap-6 px-6 py-8 lg:grid-cols-[18rem_minmax(0,1fr)]">
        {/* history */}
        <aside className="order-2 lg:order-1 lg:sticky lg:top-6 lg:self-start">
          <div className="rounded-2xl border border-slate-200 bg-white shadow-sm">
            <div className="flex items-center gap-2 border-b border-slate-100 px-4 py-3">
              <Icon path={ICON.clock} className="h-4 w-4 text-slate-500" />
              <h2 className="text-sm font-semibold text-slate-900">Scan history</h2>
              <button
                type="button"
                onClick={newScan}
                className="ml-auto inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-semibold text-indigo-600 hover:bg-indigo-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-600"
              >
                <Icon path={ICON.plus} className="h-3.5 w-3.5" />
                New scan
              </button>
            </div>
            {projects.length === 0 ? (
              <p className="px-4 py-6 text-center text-sm text-slate-500">No scans yet. Upload a project to get started.</p>
            ) : (
              <ul className="max-h-[32rem] divide-y divide-slate-100 overflow-y-auto">
                {projects.map((p) => {
                  const done = p.status === "complete" && p.launch_score !== null;
                  return (
                    <li key={p.id} className="group/item flex items-center">
                      <button
                        type="button"
                        onClick={() => loadReport(p.id)}
                        aria-current={p.id === activeId ? "true" : undefined}
                        className={`flex min-w-0 flex-1 items-center gap-3 px-4 py-3 text-left transition hover:bg-slate-50 focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-indigo-600 ${
                          p.id === activeId ? "bg-indigo-50 hover:bg-indigo-50" : ""
                        }`}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-sm font-medium text-slate-900">{p.name}</div>
                          <div className="text-xs text-slate-500">{formatDate(p.created_at)}</div>
                        </div>
                        {done ? (
                          <span className={`${PILL} tabular-nums ${scoreTone(p.launch_score).chip}`}>{p.launch_score}</span>
                        ) : (
                          <span className={`${PILL} ${statusChip(p.status)}`}>{p.status}</span>
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => deleteProject(p.id)}
                        title={`Delete ${p.name}`}
                        aria-label={`Delete ${p.name}`}
                        className="mr-2 rounded-md p-1.5 text-slate-400 opacity-0 transition hover:bg-red-50 hover:text-red-600 focus-visible:opacity-100 group-hover/item:opacity-100"
                      >
                        <Icon path={ICON.trash} className="h-4 w-4" />
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </aside>

        <main className="order-1 min-w-0 space-y-6 lg:order-2">
          {/* upload */}
          <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
            <h2 className="text-base font-semibold text-slate-900">New scan</h2>
            <p className="mt-1 text-sm text-slate-500">
              Upload your project as a .zip, or paste a GitHub repository URL. Six agents check its dependencies, map its routes, review its code,
              check it against your README, chain the findings together and write security tests.
            </p>

            <div role="tablist" aria-label="Scan source" className="mt-4 inline-flex rounded-lg bg-slate-100 p-1">
              {([["zip", "Upload ZIP"], ["github", "GitHub URL"]] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  role="tab"
                  aria-selected={mode === key}
                  disabled={scanning}
                  onClick={() => setMode(key)}
                  className={`rounded-md px-4 py-1.5 text-sm font-medium transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-indigo-600 ${
                    mode === key ? "bg-white text-indigo-700 shadow-sm" : "text-slate-600 hover:text-slate-900"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {mode === "github" && (
              <div className="mt-5 space-y-4">
                <div>
                  <label htmlFor="github-url" className="block text-xs font-medium text-slate-600">
                    Paste GitHub repository URL
                  </label>
                  <input
                    id="github-url"
                    type="url"
                    value={githubUrl}
                    disabled={scanning}
                    onChange={(e) => onGithubUrlChange(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && scanGithub()}
                    placeholder="https://github.com/username/repo"
                    aria-invalid={githubError ? true : undefined}
                    aria-describedby={githubError ? "github-url-error" : undefined}
                    className={`mt-1 block w-full rounded-lg border bg-white px-3 py-2.5 text-sm text-slate-900 shadow-sm placeholder:text-slate-400 focus:outline-none focus:ring-2 disabled:bg-slate-100 ${
                      githubError ? "border-red-400 focus:border-red-500 focus:ring-red-500/30" : "border-slate-300 focus:border-indigo-500 focus:ring-indigo-500/30"
                    }`}
                  />
                  {githubError && (
                    <p id="github-url-error" className="mt-1.5 text-xs font-medium text-red-600">
                      {githubError}
                    </p>
                  )}
                  <p className="mt-1.5 text-xs text-slate-500">Public repositories work out of the box. Repositories up to 50 MB.</p>
                </div>
                <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                  <div className="flex-1">
                    <label htmlFor="github-name" className="block text-xs font-medium text-slate-600">
                      Project name <span className="font-normal text-slate-400">(optional)</span>
                    </label>
                    <input
                      id="github-name"
                      type="text"
                      value={githubName}
                      maxLength={80}
                      disabled={scanning}
                      onChange={(e) => setGithubName(e.target.value)}
                      placeholder="defaults to the repository name"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm text-slate-900 shadow-sm placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 disabled:bg-slate-100"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={scanGithub}
                    disabled={!githubUrl.trim() || scanning}
                    className="inline-flex items-center justify-center gap-2 rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600 disabled:cursor-not-allowed disabled:bg-slate-300"
                  >
                    {scanning ? (
                      <>
                        <Spinner />
                        Scanning…
                      </>
                    ) : (
                      "Scan Repository"
                    )}
                  </button>
                </div>
              </div>
            )}

            {mode === "zip" && (<>
            <label
              onDragOver={(e: DragEvent<HTMLLabelElement>) => {
                e.preventDefault();
                if (!scanning) setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={onDrop}
              className={`mt-5 flex cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed px-6 py-9 text-center transition focus-within:ring-2 focus-within:ring-indigo-500 focus-within:ring-offset-2 ${
                dragging
                  ? "border-indigo-500 bg-indigo-50"
                  : file
                    ? "border-green-400 bg-green-50/50"
                    : "border-slate-300 bg-slate-50 hover:border-indigo-400 hover:bg-indigo-50/40"
              } ${scanning ? "pointer-events-none opacity-60" : ""}`}
            >
              <input
                id="project-zip"
                type="file"
                accept=".zip"
                disabled={scanning}
                onChange={(e: ChangeEvent<HTMLInputElement>) => acceptFile(e.target.files?.[0])}
                className="sr-only"
              />
              <span className={`flex h-12 w-12 items-center justify-center rounded-full ${file ? "bg-green-100 text-green-600" : "bg-white text-indigo-500 shadow-sm ring-1 ring-slate-200"}`}>
                <Icon path={file ? ICON.check : ICON.upload} className="h-6 w-6" />
              </span>
              {file ? (
                <>
                  <span className="text-sm font-semibold text-slate-900">{file.name}</span>
                  <span className="text-xs text-slate-500">{formatSize(file.size)} · click or drop to replace</span>
                </>
              ) : (
                <>
                  <span className="text-sm font-semibold text-slate-900">
                    {dragging ? "Drop to upload" : "Drag and drop your project .zip here"}
                  </span>
                  <span className="text-xs text-slate-500">or click to browse · up to 100 MB</span>
                </>
              )}
            </label>

            <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-end">
              <div className="flex-1">
                <label htmlFor="project-name" className="block text-xs font-medium text-slate-600">
                  Project name
                </label>
                <input
                  id="project-name"
                  type="text"
                  value={name}
                  maxLength={80}
                  disabled={scanning}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. shop-api"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2.5 text-sm text-slate-900 shadow-sm placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/30 disabled:bg-slate-100"
                />
              </div>
              <button
                type="button"
                onClick={analyze}
                disabled={!file || scanning}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600 disabled:cursor-not-allowed disabled:bg-slate-300"
              >
                {scanning ? (
                  <>
                    <Spinner />
                    Scanning…
                  </>
                ) : (
                  "Analyze Project"
                )}
              </button>
            </div>
            </>)}
          </section>

          {error && (
            <div role="alert" className="flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
              <Icon path={ICON.warning} className="mt-0.5 h-5 w-5 shrink-0 text-red-500" />
              <span>{error}</span>
            </div>
          )}

          {/* scanning */}
          {scanning && (
            <section aria-live="polite" className="rounded-2xl border border-indigo-100 bg-white p-6 shadow-sm">
              <div className="flex items-center gap-3">
                <Spinner className="h-5 w-5 text-indigo-600" />
                <div>
                  <div className="text-sm font-semibold text-slate-900">Scanning {scanLabel}</div>
                  <div className="text-xs text-slate-500">
                    {elapsed}s elapsed{scanMessage ? ` · ${scanMessage}` : " · streaming live progress"}
                  </div>
                </div>
              </div>
              {(() => {
                const activeIdx = SCAN_STAGES.findIndex((s) => s.key === scanStage);
                const pct = activeIdx >= 0 ? Math.round(((activeIdx + 1) / SCAN_STAGES.length) * 100) : 8;
                return (
                  <>
                    <div className="mt-4 h-1.5 overflow-hidden rounded-full bg-slate-100">
                      <div
                        className="h-full rounded-full bg-indigo-500 transition-all duration-500"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    <div className="mt-4 flex flex-wrap gap-2">
                      {SCAN_STAGES.map((stage, i) => {
                        const isDone = activeIdx > i || scanStage === "complete";
                        const isActive = activeIdx === i;
                        return (
                          <span
                            key={stage.key}
                            className={`rounded-full px-3 py-1 text-xs font-medium ring-1 ring-inset transition ${
                              isDone
                                ? "bg-green-50 text-green-700 ring-green-600/20"
                                : isActive
                                  ? "animate-pulse bg-indigo-600 text-white ring-indigo-600"
                                  : "bg-slate-50 text-slate-500 ring-slate-200"
                            }`}
                          >
                            {isDone ? `✓ ${stage.label}` : stage.label}
                          </span>
                        );
                      })}
                    </div>
                  </>
                );
              })()}
            </section>
          )}

          {/* loading skeleton */}
          {loadingReport && !scanning && (
            <div className="animate-pulse space-y-4" aria-label="Loading report">
              <div className="h-56 rounded-2xl bg-slate-200/70" />
              <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
                {[0, 1, 2, 3].map((i) => (
                  <div key={i} className="h-28 rounded-2xl bg-slate-200/70" />
                ))}
              </div>
              <div className="h-64 rounded-2xl bg-slate-200/70" />
            </div>
          )}

          {/* empty welcome state */}
          {!report && !scanning && !loadingReport && !error && (
            <section className="rounded-2xl border border-dashed border-slate-300 bg-white/60 px-6 py-12 text-center">
              <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-indigo-50 text-indigo-600">
                <Icon path={ICON.shield} className="h-6 w-6" />
              </span>
              <h2 className="mt-4 text-base font-semibold text-slate-900">Your launch-readiness report appears here</h2>
              <p className="mx-auto mt-1 max-w-md text-sm text-slate-500">
                Upload a project above, or pick an earlier scan from the history.
              </p>
            </section>
          )}

          {/* dashboard */}
          {report && !scanning && (
            <>
              <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
                <div className="flex flex-col items-center gap-6 sm:flex-row">
                  <ScoreRing key={report.project.id} score={report.launch_score} />
                  <div className="min-w-0 text-center sm:text-left">
                    <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">Launch readiness</p>
                    <h2 className={`mt-1 text-3xl font-semibold tracking-tight ${tone.text}`}>{tone.label}</h2>
                    <p className="mt-1 truncate text-sm text-slate-600">
                      <span className="font-medium text-slate-900">{report.project.name}</span>
                      {report.project.created_at ? ` · scanned ${formatDate(report.project.created_at)}` : ""}
                    </p>
                    <div className="mt-4 flex flex-wrap justify-center gap-2 sm:justify-start">
                      {(["critical", "high", "medium", "low"] as Severity[]).map((sev) => (
                        <span
                          key={sev}
                          className={`${PILL} gap-1.5 tabular-nums ${countBy(sev) > 0 ? SEVERITY_STYLE[sev].badge : "bg-slate-50 text-slate-400 ring-slate-200"}`}
                        >
                          <span className={`h-1.5 w-1.5 rounded-full ${countBy(sev) > 0 ? SEVERITY_STYLE[sev].dot : "bg-slate-300"}`} />
                          {countBy(sev)} {SEVERITY_STYLE[sev].label}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="mt-6 flex flex-wrap items-center justify-center gap-3 border-t border-slate-100 pt-5 sm:justify-start">
                  <a
                    href={`${API}/projects/${report.project.id}/report/download`}
                    className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600"
                  >
                    <Icon path={ICON.download} className="h-4 w-4" />
                    Download Report
                  </a>
                  <a
                    href={`${API}/projects/${report.project.id}/report/sarif`}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-5 py-2.5 text-sm font-semibold text-slate-800 shadow-sm transition hover:bg-slate-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600"
                  >
                    <Icon path={ICON.download} className="h-4 w-4" />
                    Download SARIF
                  </a>
                  {hasPatches && (
                    <a
                      href={`${API}/projects/${report.project.id}/patches/download`}
                      className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-5 py-2.5 text-sm font-semibold text-slate-800 shadow-sm transition hover:bg-slate-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600"
                    >
                      <Icon path={ICON.download} className="h-4 w-4" />
                      Download Patches (.diff)
                    </a>
                  )}
                  <button
                    type="button"
                    onClick={() => rescanProject(report.project.id, report.project.name)}
                    disabled={scanning}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold text-slate-800 shadow-sm transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <Icon path={ICON.refresh} className="h-4 w-4" />
                    Re-scan
                  </button>
                  {tests.length > 0 ? (
                    <a
                      href={`${API}/projects/${report.project.id}/tests/download`}
                      className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-5 py-2.5 text-sm font-semibold text-slate-800 shadow-sm transition hover:bg-slate-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600"
                    >
                      <Icon path={ICON.download} className="h-4 w-4" />
                      Download Tests
                    </a>
                  ) : (
                    <span
                      aria-disabled="true"
                      title="No tests were generated for this scan"
                      className="inline-flex cursor-not-allowed items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-5 py-2.5 text-sm font-semibold text-slate-400"
                    >
                      <Icon path={ICON.download} className="h-4 w-4" />
                      Download Tests
                    </span>
                  )}
                  <span className="text-xs text-slate-500">Report: printable HTML · Tests: .zip</span>
                </div>
              </section>

              <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
                <StatCard
                  label="Findings"
                  value={issues.length}
                  hint={`${findings.length - issues.length} routes mapped`}
                  icon={ICON.warning}
                  iconStyle="bg-orange-50 text-orange-600"
                />
                <StatCard
                  label="Attack chains"
                  value={chains.length}
                  hint={chains.length ? "findings that combine" : "none detected"}
                  icon={ICON.link}
                  iconStyle="bg-rose-50 text-rose-600"
                />
                <StatCard
                  label="Spec issues"
                  value={specFindings.length}
                  hint="docs vs. code"
                  icon={ICON.document}
                  iconStyle="bg-teal-50 text-teal-600"
                />
                <StatCard
                  label="Tests generated"
                  value={report.generated_tests}
                  hint={report.generated_tests ? "ready to download" : "nothing to test yet"}
                  icon={ICON.beaker}
                  iconStyle="bg-indigo-50 text-indigo-600"
                />
              </div>

              {/* findings */}
              <Section
                title="Findings"
                count={issues.length}
                icon={ICON.warning}
                action={
                  findings.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        type="search"
                        value={findingSearch}
                        onChange={(e) => setFindingSearch(e.target.value)}
                        placeholder="Filter by title or file..."
                        aria-label="Filter findings"
                        className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-indigo-500 focus:bg-white focus:outline-none"
                      />
                      <select
                        aria-label="Filter by agent"
                        value={agentFilter}
                        onChange={(e) => setAgentFilter(e.target.value)}
                        className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700"
                      >
                        <option value="all">All agents</option>
                        {["dependency", "secrets", "recon", "sast", "spec"].map((a) => (
                          <option key={a} value={a}>
                            {a}
                          </option>
                        ))}
                      </select>
                      <select
                        aria-label="Filter by triage status"
                        value={statusFilter}
                        onChange={(e) => setStatusFilter(e.target.value)}
                        className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700"
                      >
                        <option value="all">All statuses</option>
                        <option value="open">Open only</option>
                        <option value="dismissed">Dismissed / resolved</option>
                      </select>
                    </div>
                  ) : undefined
                }
              >
                {findings.length === 0 ? (
                  <EmptyState>No findings. Nothing to report for this project.</EmptyState>
                ) : filteredFindings.length === 0 ? (
                  <EmptyState>No findings match your current filters.</EmptyState>
                ) : (
                  <div className="divide-y divide-slate-100">
                    {SEVERITIES.map((sev) => {
                      const group = filteredFindings.filter((f) => f.severity === sev);
                      if (group.length === 0) return null;
                      return (
                        <details key={sev} open={sev !== "info"} className="group/sev">
                          <summary className="flex cursor-pointer list-none items-center gap-3 bg-slate-50/70 px-5 py-2.5 hover:bg-slate-100/70 [&::-webkit-details-marker]:hidden">
                            <Icon path={ICON.chevron} className="h-4 w-4 text-slate-400 transition-transform group-open/sev:rotate-90" />
                            <SeverityBadge severity={sev} />
                            <span className="text-sm font-medium text-slate-700">
                              {group.length} {group.length === 1 ? "finding" : "findings"}
                            </span>
                            {sev === "info" && <span className="text-xs text-slate-400">mapped routes and notes</span>}
                          </summary>
                          <ul className="divide-y divide-slate-100 border-t border-slate-100">
                            {group.map((f) => (
                              <FindingRow
                                key={f.id}
                                f={f}
                                onStatusChange={updateFindingStatus}
                                updating={updatingFindingId === f.id}
                              />
                            ))}
                          </ul>
                        </details>
                      );
                    })}
                  </div>
                )}
              </Section>

              {/* attack chains */}
              <Section title="Attack chains" count={chains.length} icon={ICON.link}>
                {chains.length === 0 ? (
                  <EmptyState>No attack chains detected: no findings combine into a worse attack.</EmptyState>
                ) : (
                  <ul className="space-y-3 p-5">
                    {chains.map((c) => (
                      <li key={c.id} className="rounded-xl border border-slate-200 p-4">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={c.severity} />
                          <h3 className="font-semibold text-slate-900">{c.title}</h3>
                        </div>
                        <p className="mt-2 whitespace-pre-line text-sm leading-relaxed text-slate-600">{c.description}</p>
                        {c.finding_ids.length > 0 && (
                          <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                            <span className="font-medium text-slate-500">Composed of</span>
                            {c.finding_ids.map((id) => (
                              <span
                                key={id}
                                title={findingsById.get(id)?.title}
                                className="inline-flex max-w-[18rem] items-center gap-1.5 rounded-md bg-slate-100 px-2 py-1 text-slate-700 ring-1 ring-inset ring-slate-200"
                              >
                                <span className="font-mono font-semibold">#{id}</span>
                                <span className="truncate">{findingsById.get(id)?.title}</span>
                              </span>
                            ))}
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </Section>

              {/* spec violations */}
              <Section title="Spec violations" count={specFindings.length} icon={ICON.document}>
                {specFindings.length === 0 ? (
                  <EmptyState>
                    {specNotes.length > 0
                      ? "No README or spec was found, so the code could not be checked against documentation."
                      : "The code matches what the documentation says."}
                  </EmptyState>
                ) : (
                  <ul className="divide-y divide-slate-100">
                    {specFindings.map((f) => {
                      const verdict = specVerdict(f);
                      const ruleBased = /Rule-based/i.test(f.description ?? "");
                      return (
                        <li key={f.id} className="px-5 py-4">
                          <div className="flex flex-wrap items-center gap-2">
                            {verdict && <span className={`${PILL} ${verdict.badge}`}>{verdict.label}</span>}
                            <SeverityBadge severity={f.severity} />
                            <span className={`${PILL} ${ruleBased ? "bg-slate-100 text-slate-600 ring-slate-500/20" : "bg-teal-50 text-teal-700 ring-teal-600/20"}`}>
                              {ruleBased ? "Rule-based" : "AI-verified"}
                            </span>
                          </div>
                          <p className="mt-2 font-medium text-slate-900">{f.title.replace(/^Spec:\s*/, "")}</p>
                          <p className="mt-1 text-sm leading-relaxed text-slate-600">{f.description}</p>
                          {f.file_path && (
                            <p className="mt-1.5 font-mono text-xs text-slate-500">
                              {f.file_path}
                              {f.line_number ? `:${f.line_number}` : ""}
                            </p>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </Section>

              {/* generated tests */}
              <Section
                title="Generated tests"
                count={report.generated_tests}
                icon={ICON.beaker}
                action={
                  tests.length > 0 ? (
                    <a
                      href={`${API}/projects/${report.project.id}/tests/download`}
                      className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm transition hover:bg-indigo-500 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-600"
                    >
                      <Icon path={ICON.download} className="h-4 w-4" />
                      Download Tests (.zip)
                    </a>
                  ) : undefined
                }
              >
                {tests.length === 0 ? (
                  <EmptyState>No tests were generated: there were no testable findings for this project.</EmptyState>
                ) : (
                  <>
                    <p className="border-b border-slate-100 bg-amber-50/60 px-5 py-3 text-xs text-amber-900">
                      Each test asserts the secure behaviour, so it should fail until the matching finding is fixed. They
                      were machine-generated: review them before running.
                    </p>
                    <ul className="divide-y divide-slate-100">
                      {tests.map((t) => (
                        <li key={t.id} className="px-5 py-3">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-sm font-medium text-slate-900">{t.file_name}</span>
                            <span className={`${PILL} ${FRAMEWORK_STYLE[t.framework] ?? "bg-slate-100 text-slate-600 ring-slate-500/20"}`}>{t.framework}</span>
                            <span className={`${PILL} ${KIND_STYLE[t.kind] ?? KIND_STYLE.other}`}>{t.kind}</span>
                            <span className={`${PILL} bg-slate-100 text-slate-600 ring-slate-500/20`}>{t.source}</span>
                            {!t.runnable && (
                              <span className={`${PILL} bg-amber-50 text-amber-800 ring-amber-600/20`}>Not runnable yet</span>
                            )}
                          </div>
                          <p className="mt-1 text-sm text-slate-600">{t.title}</p>
                          {t.note && <p className="mt-1 text-xs text-slate-500">{t.note}</p>}
                          <details className="group mt-2">
                            <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-xs font-medium text-indigo-600 hover:text-indigo-500 [&::-webkit-details-marker]:hidden">
                              <Icon path={ICON.chevron} className="h-3 w-3 transition-transform group-open:rotate-90" />
                              Show code
                            </summary>
                            <CodeBlock code={t.code} />
                          </details>
                        </li>
                      ))}
                    </ul>
                  </>
                )}
              </Section>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
