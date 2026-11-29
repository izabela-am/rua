import { sql } from "drizzle-orm";
import type { Tx } from "./db/client.js";
import type { Classification } from "./db/schema.js";

const WINDOW_DAYS = 30;

type ReportEvidence = {
  published: string | null;
  reporters: string[];
  volume: { total: number; aligned: number; failingBoth: number };
  blockers: Array<{ ip: string; classification: Classification; failingBoth: number }>;
};

export async function reportReadiness(tx: Tx, domainId: string, now: Date) {
  const from = new Date(now.getTime() - WINDOW_DAYS * 86_400_000).toISOString();
  const to = now.toISOString();
  const rows = await tx.execute<ReportEvidence>(sql`
    with window_reports as (
      select id, reporter_org
      from reports
      where domain_id = ${domainId} and end_at between ${from}::timestamptz and ${to}::timestamptz
    ), source_counts as (
      select rr.source_ip,
             sum(rr.count) as total,
             sum(rr.count) filter (where rr.dkim_aligned or rr.spf_aligned) as aligned,
             sum(rr.count) filter (where not rr.dkim_aligned and not rr.spf_aligned) as failing_both
      from window_reports r
      join report_records rr on rr.report_id = r.id
      group by rr.source_ip
    )
    select (
             select policy_published->>'p'
             from reports
             where domain_id = ${domainId} and end_at <= ${to}::timestamptz
             order by end_at desc, received_at desc, id desc
             limit 1
           ) as published,
           coalesce((select jsonb_agg(distinct reporter_org order by reporter_org) from window_reports), '[]') as reporters,
           jsonb_build_object(
             'total', coalesce(sum(s.total), 0),
             'aligned', coalesce(sum(s.aligned), 0),
             'failingBoth', coalesce(sum(s.failing_both), 0)
           ) as volume,
           coalesce(jsonb_agg(jsonb_build_object(
             'ip', host(s.source_ip),
             'classification', coalesce(ds.classification, 'unknown'),
             'failingBoth', s.failing_both
           ) order by s.failing_both desc, s.source_ip) filter (where s.failing_both > 0), '[]') as blockers
    from source_counts s
    left join domain_sources ds on ds.domain_id = ${domainId} and ds.source_ip = s.source_ip`);

  const evidence = rows[0]!; // The aggregate query returns one row even for an empty window.
  return {
    ...evidence,
    status: "insufficient_evidence" as const,
    window: { from, to },
    evidenceGaps: [
      evidence.volume.total === 0 ? "No messages reported in this window." : "Coverage beyond the reports received is unknown.",
      "Sender authorization and delivery under enforcement are unverified.",
    ],
    record: null,
  };
}
