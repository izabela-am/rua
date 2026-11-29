import { eq } from "drizzle-orm";
import { afterAll, beforeAll, expect, test } from "vitest";
import { auditDomain, checkOwnership, expireRaw } from "../src/daily.js";
import { domains, reportRecords, reports } from "../src/db/schema.js";
import type { Deps } from "../src/deps.js";
import { ingestStored, storeAttachment } from "../src/ingest.js";
import { classifySource, distinctSourceIps } from "../src/intel/sources.js";
import { FIXTURE_NOW, fakeMail, fakeResolver, fixture, newAccount, REPORTS_DOMAIN, setupDb, testClient, testDeps, verifiedDomainFor } from "./helpers.js";

let db: Awaited<ReturnType<typeof setupDb>>;
let deps: Deps;
let client: ReturnType<typeof testClient>;
const mail = fakeMail();
const resolver = fakeResolver({ txt: {}, ptr: {}, a: {} });

beforeAll(async () => {
  db = await setupDb();
  deps = testDeps(db, { mail, resolver });
  client = testClient(deps);
});
afterAll(() => db.close());

async function domainWithReport(name: string, filename = "google.xml") {
  const me = newAccount();
  const domain = await verifiedDomainFor(client, deps, me, name);
  mail.byEmail[`em_${name}`] = new TextEncoder().encode(new TextDecoder().decode(fixture(filename)).replaceAll("example.com", name));
  const key = await storeAttachment(deps, { domainId: domain.id, emailId: `em_${name}` });
  const r = await ingestStored(deps, { domainId: domain.id, accountId: me, key: key! });
  if (r.duplicate) throw new Error();
  for (const ip of await distinctSourceIps(db.workerDb, r.reportId)) {
    await classifySource(deps, { domainId: domain.id, accountId: me }, ip, FIXTURE_NOW);
  }
  const [row] = await db.workerDb.select().from(domains).where(eq(domains.id, domain.id));
  return { me, domain, row: row!, reportId: r.reportId };
}

test("readiness reflects receiver alignment flags and unknown failures", async () => {
  const { me, domain } = await domainWithReport("ready.test");
  const res = await client.call(me, "GET", `/api/domains/${domain.id}/readiness`);
  expect(res.status).toBe(200);
  expect(res.body).toMatchObject({
    published: "none",
    status: "insufficient_evidence",
    reporters: ["google.com"],
    volume: { total: 419, aligned: 412, failingBoth: 7 },
    blockers: [{ ip: "45.33.12.9", classification: "unknown", failingBoth: 7 }],
    record: null,
  });
  expect(res.body).not.toHaveProperty("survival");
  expect(res.body).not.toHaveProperty("recommended");
});

test("the mixed Google source retains all three failures and their report evidence", async () => {
  const { me, domain, row, reportId } = await domainWithReport("mixed.test", "google-mixed.xml");
  const res = await client.call(me, "GET", `/api/domains/${domain.id}/readiness`);
  expect(res.status).toBe(200);
  expect(res.body).toMatchObject({
    published: "quarantine",
    status: "insufficient_evidence",
    volume: { total: 10, aligned: 7, failingBoth: 3 },
    blockers: [{ ip: "209.85.220.41", classification: "known_forwarder", failingBoth: 3 }],
    record: null,
  });
  const list = await client.call(me, "GET", `/api/domains/${domain.id}/reports`);
  expect(list.body.reports[0]).toMatchObject({
    messages: 10,
    policyPublished: { domain: "mixed.test", p: "quarantine", np: "none", testing: "n", discoveryMethod: "treewalk" },
  });
  const records = await client.call(me, "GET", `/api/reports/${reportId}/records`);
  expect(records.body.records).toMatchObject([
    { count: 7, disposition: "pass", dkimAligned: true, spfAligned: false, policyOverrideReasons: [] },
    {
      count: 3,
      disposition: "none",
      dkimAligned: false,
      spfAligned: false,
      authResults: [{ type: "dkim", result: "fail" }, { type: "spf", result: "pass", scope: "mfrom" }],
      policyOverrideReasons: [{ type: "trusted_forwarder", comment: "Receiver override in this synthetic fixture" }],
    },
  ]);
  const result = await auditDomain(deps, row, REPORTS_DOMAIN, FIXTURE_NOW);
  expect(result.alerts).toEqual([]);
});

test("readiness excludes reports outside the window and counts rows stored before override capture", async () => {
  const me = newAccount();
  const domain = await verifiedDomainFor(client, deps, me, "window.test");
  const path = `/api/domains/${domain.id}/readiness`;
  const window = { from: "2025-10-12T12:00:00.000Z", to: FIXTURE_NOW.toISOString() };
  const empty = await client.call(me, "GET", path);
  expect(empty.body).toMatchObject({
    published: null,
    status: "insufficient_evidence",
    window,
    reporters: [],
    volume: { total: 0, aligned: 0, failingBoth: 0 },
    blockers: [],
    record: null,
  });

  for (const [reporterOrg, end, count] of [
    ["old", "2025-10-12T11:59:59.999Z", 20],
    ["inside", window.from, 2],
    ["inside", window.to, 3],
    ["future", "2025-11-11T12:00:00.001Z", 30],
  ] as const) {
    const endAt = new Date(end);
    const [report] = await db.workerDb.insert(reports).values({
      domainId: domain.id, accountId: me, reporterOrg, reportId: end, beginAt: endAt, endAt,
      policyPublished: { p: reporterOrg === "future" ? "reject" : "none", pct: 100, adkim: "r", aspf: "r" },
    }).returning({ id: reports.id });
    await db.workerDb.insert(reportRecords).values({
      reportId: report!.id, accountId: me, sourceIp: "192.0.2.10", count, disposition: "none",
      dkimAligned: false, spfAligned: true, headerFrom: domain.name, authResults: [],
    });
  }

  expect((await client.call(me, "GET", path)).body).toMatchObject({
    published: "none",
    window,
    reporters: ["inside"],
    volume: { total: 5, aligned: 5, failingBoth: 0 },
    blockers: [],
  });
});

test("the first audit is a baseline; later new findings raise alerts", async () => {
  const { me, domain, row } = await domainWithReport("audited.test");
  resolver.records.txt!["audited.test"] = [["v=spf1 include:_spf.google.com -all"]];
  resolver.records.txt!["_spf.google.com"] = [["v=spf1 ip4:209.85.128.0/17 ~all"]];
  resolver.records.txt!["_dmarc.audited.test"] = [[`v=DMARC1; p=none; rua=mailto:${domain.rua}`]];

  const first = await auditDomain(deps, row, REPORTS_DOMAIN, FIXTURE_NOW);
  expect(first.alerts.filter((a) => a.kind === "audit_finding")).toEqual([]);

  // Someone adds +all.
  resolver.records.txt!["audited.test"] = [["v=spf1 include:_spf.google.com +all"]];
  const second = await auditDomain(deps, row, REPORTS_DOMAIN, new Date(FIXTURE_NOW.getTime() + 86_400_000));
  expect(second.alerts.map((a) => [a.kind, a.payload.code])).toEqual([["audit_finding", "spf_plus_all"]]);

  const audit = await client.call(me, "GET", `/api/domains/${domain.id}/audit`);
  expect(audit.body.records.spf).toBe("v=spf1 include:_spf.google.com +all");
  // DKIM selector "google" came from the report and has no key published here.
  expect(audit.body.findings.map((f: { code: string }) => f.code)).toEqual(
    expect.arrayContaining(["spf_plus_all", "dmarc_p_none", "dkim_missing", "mta_sts_missing", "tls_rpt_missing"]),
  );
  expect(audit.body.history[0]).toMatchObject({ code: "spf_plus_all", change: "appeared" });
});

test("a domain whose TXT disappears loses verification and its data", async () => {
  const { me, domain, row } = await domainWithReport("lost.test");
  delete resolver.records.txt!["_rua.lost.test"];
  const r = await checkOwnership(deps, row, FIXTURE_NOW);
  expect(r).toMatchObject({ verified: false, alert: { kind: "ownership_lost" } });
  expect((await client.call(me, "GET", `/api/domains/${domain.id}/reports`)).status).toBe(403);
});

test("an all-aligned report has insufficient evidence and raises no policy-ready alert", async () => {
  const { me, domain, row } = await domainWithReport("clean.test", "yahoo.xml");
  const res = await client.call(me, "GET", `/api/domains/${domain.id}/readiness`);
  expect(res.body).toMatchObject({
    published: "none",
    status: "insufficient_evidence",
    volume: { failingBoth: 0 },
    blockers: [],
    record: null,
  });
  expect(res.body.volume.aligned).toBeGreaterThan(0);
  expect(res.body.volume.aligned).toBe(res.body.volume.total);
  const result = await auditDomain(deps, row, REPORTS_DOMAIN, FIXTURE_NOW);
  expect(result.alerts).toEqual([]);
});

test("raw objects expire after 30 days; parsed rows stay", async () => {
  const { domain } = await domainWithReport("expire.test");
  const [rep] = await db.workerDb.select().from(reports).where(eq(reports.domainId, domain.id));
  expect(await deps.store.get(rep!.rawObjectKey!)).toBeTruthy();

  expect(await expireRaw(deps, new Date(Date.now() + 29 * 86_400_000))).toBe(0);
  expect(await expireRaw(deps, new Date(Date.now() + 31 * 86_400_000))).toBeGreaterThanOrEqual(1);
  const [after] = await db.workerDb.select().from(reports).where(eq(reports.id, rep!.id));
  expect(after!.rawObjectKey).toBeNull();
  await expect(deps.store.get(rep!.rawObjectKey!)).rejects.toThrow();
});
