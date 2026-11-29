import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Badge, Card, ErrorText } from "../../components/ui";
import { fmtDate, fmtDateTime, fmtNum } from "../../lib/format";
import { useApi } from "../../lib/useApi";

type Readiness = {
  published: string | null;
  status: "insufficient_evidence";
  window: { from: string; to: string };
  reporters: string[];
  volume: { total: number; aligned: number; failingBoth: number };
  blockers: Array<{ ip: string; classification: string; failingBoth: number }>;
  evidenceGaps: string[];
};

type Finding = { code: string; severity: "high" | "medium" | "low" | "info"; message: string; fix: string; selector?: string };
type Audit = {
  takenAt: string | null;
  findings: Finding[];
  history: Array<{ code: string; selector?: string; change: "appeared" | "cleared"; at: string }>;
};
type DeliveryDay = { day: string; delivered: number; bounced: number; complained: number };

const SEVERITY = { high: "red", medium: "amber", low: "zinc", info: "blue" } as const;
const SOURCE_LABEL: Record<string, string> = {
  aligned_sender: "Aligned sender",
  known_forwarder: "Known forwarder",
  unknown: "Unknown source",
};

export function Overview({ domainId }: { domainId: string }) {
  const r = useApi<Readiness>(`/domains/${domainId}/readiness`);
  const audit = useApi<Audit>(`/domains/${domainId}/audit`);
  const delivery = useApi<{ days: DeliveryDay[] }>(`/domains/${domainId}/delivery?days=30`);

  return (
    <div className="space-y-4">
      <Card title="Policy readiness">
        <ErrorText error={r.error} />
        {r.data && (
          <div className="space-y-3 text-sm">
            <div className="flex flex-wrap items-center gap-4">
              {r.data.status === "insufficient_evidence" && <Badge tone="amber">Insufficient evidence</Badge>}
              <span>Last reported policy {r.data.published ? `p=${r.data.published}` : "unknown"}</span>
            </div>
            <p className="text-zinc-500">
              Reports ending between {fmtDateTime(r.data.window.from)} and {fmtDateTime(r.data.window.to)}
            </p>
            {r.data.reporters.length > 0 && <p>Reporters · {r.data.reporters.join(", ")}</p>}
            {r.data.volume.total > 0 && (
              <p className="tabular-nums">
                {fmtNum(r.data.volume.total)} reported · {fmtNum(r.data.volume.aligned)} aligned · {fmtNum(r.data.volume.failingBoth)} failed both
              </p>
            )}
            <p className="text-zinc-600">{r.data.evidenceGaps.join(" ")}</p>
            {r.data.blockers.length > 0 && (
              <details>
                <summary className="cursor-pointer font-medium">Messages failing both DKIM and SPF alignment by source</summary>
                <ul className="mt-1 text-xs">
                  {r.data.blockers.map((b) => (
                    <li key={b.ip}>
                      <span className="font-mono">{b.ip}</span> · {SOURCE_LABEL[b.classification] ?? b.classification} · {fmtNum(b.failingBoth)} failed
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        )}
      </Card>

      <Card title="Delivery from Resend">
        {delivery.data?.days.length ? (
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={delivery.data.days}>
              <CartesianGrid strokeDasharray="3 3" stroke="#e4e4e7" />
              <XAxis dataKey="day" tick={{ fontSize: 11 }} />
              <YAxis tick={{ fontSize: 11 }} />
              <Tooltip />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Bar dataKey="delivered" stackId="a" fill="#059669" name="Delivered" />
              <Bar dataKey="bounced" stackId="a" fill="#d97706" name="Bounced" />
              <Bar dataKey="complained" stackId="a" fill="#dc2626" name="Complained" />
            </BarChart>
          </ResponsiveContainer>
        ) : (
          <p className="text-sm text-zinc-500">No Resend events yet. Connect a Resend webhook on the Setup tab.</p>
        )}
      </Card>

      <Card title={audit.data?.takenAt ? `DNS records, checked ${fmtDate(audit.data.takenAt)}` : "DNS records"}>
        {audit.data && !audit.data.takenAt && <p className="text-sm text-zinc-500">The first audit runs at 06:00 UTC.</p>}
        <ul className="space-y-2">
          {audit.data?.findings.map((f) => (
            <li key={f.code + (f.selector ?? "")} className="text-sm">
              <div className="flex items-center gap-2">
                <Badge tone={SEVERITY[f.severity]}>{f.severity}</Badge>
                <span>{f.message}</span>
              </div>
              <p className="ml-14 text-xs text-zinc-600">{f.fix}</p>
            </li>
          ))}
        </ul>
        {audit.data && audit.data.history.length > 0 && (
          <details className="mt-3 text-xs text-zinc-600">
            <summary className="cursor-pointer">History</summary>
            <ul className="mt-1">
              {audit.data.history.map((h, i) => (
                <li key={i}>
                  {fmtDate(h.at)} · {h.code}
                  {h.selector && ` (${h.selector})`} {h.change}
                </li>
              ))}
            </ul>
          </details>
        )}
      </Card>
    </div>
  );
}
