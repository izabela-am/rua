# RFC 0002 — DMARC readiness from receiver reports

Use receiver-reported alignment to show a domain owner which sources need investigation. Rua now returns **Insufficient evidence** for a policy change, even when every reported message aligned. This supersedes RFC 0001’s readiness rule. Review what evidence an owner would need before extending `p=quarantine` or `p=reject` to an entire domain. [RFC 0001](rfc-0001-rua.md#what-drives-the-recommendation)

## What changed for a domain owner

Rua’s synthetic Google Workspace report has ten messages from one IP. The old calculation counted all ten toward its 99.5% reject threshold because Rua labeled the IP a known forwarder. The receiver reported two different outcomes for that IP. [Sample report](../packages/dmarc-parser/fixtures/google-mixed.xml)

| Messages | What the receiver reported | What Rua counts |
| --- | --- | --- |
| 7 | DKIM aligned with the visible From domain, SPF did not, and the disposition was `pass`. | 7 aligned |
| 3 | SPF authenticated a different domain and DKIM failed. The receiver recorded disposition `none` with a `trusted_forwarder` override. | 3 failed both alignment checks |

The owner now sees all three failures beside the known-forwarder label and can open the report to read the override. The override explains why the receiver set aside the published quarantine policy. Whether those messages reached the intended mailbox is a separate question. [Readiness integration test](../packages/api/test/daily.test.ts) · [DMARC report fields](https://www.rfc-editor.org/rfc/rfc9990.html#section-3.1.1.9)

## How Rua counts the evidence

1. Select the domain’s reports whose **end time** falls in the 30 days up to the assessment time, including both endpoints. Show the reporting organizations in that window. Show the policy from the latest report ending at or before the assessment, even if that report predates the window.
2. Sum each row’s message count. A receiver-reported pass for either DKIM or SPF alignment counts the row as aligned once. Group dual failures by source IP and show the failed count beside its classification. The classification supplies context and carries no weight in the calculation. [Readiness query](../packages/api/src/readiness.ts)
3. Preserve the reported disposition, raw authentication results, SPF scope, and override reasons with any receiver comments. This lets an owner inspect a `pass` disposition in an RFC 9990 report or a `sampled_out` override in a legacy RFC 7489 report. [Parser tests](../packages/dmarc-parser/test/parse.test.ts)

## What the readiness response means

`GET /api/domains/:id/readiness` returns the window, reporters, counts, failing sources, and evidence gaps. Its only implemented status is `insufficient_evidence`, with `record: null`. An all-aligned window gives the owner a count. An empty window tells them that Rua received no message counts for the period. Neither establishes coverage of every authorized mail stream or delivery under enforcement. Clients that used `recommended` or `survival` must switch to the new fields. [Readiness endpoint](../packages/api/src/routes/policy.ts)

The daily audit stops generating `policy_ready` alerts. The delivery handler skips previously queued events of that kind, and the dashboard labels stored alerts “Previous policy estimate.” When a domain publishes `p=none`, the DNS audit asks the owner to investigate failures and verify delivery before changing policy. [Alert handler](../packages/api/src/inngest/functions.ts) · [Alert history](../packages/web/src/pages/domain/Alerts.tsx)

## What would justify a stronger verdict

The project spec calls for an independent review outside Rua. For a critical stream such as invoices, identify its authorized sender, direct and forwarded paths, expected mailbox, and delivery deadline. Reconcile the original attachments with `parsedmarc --offline` and SQL. Use time-matched DNS, sender logs, and receiver or mailbox evidence to establish which policy applied and where the messages arrived.

For quarantine, the reviewer needs observed delivery to the required destination on each scoped path under quarantine. For reject, the project also requires a valid aligned DKIM signature on each critical path under reject. Record the verdict before opening a separate set of receiver outcomes, then check the predicted destination and timing. A domain-wide verdict requires coverage of every affected critical path. The committed fixture checks the arithmetic. Field validation of delivery remains open. [Readiness acceptance criteria](https://github.com/izabela-am/rua/blob/173091727dfff022ae7d7e5f6b1779d50a4f4849/specs/rua.md#phase-5-policy-readiness-record-audit-daily-cron)

## Proposed rollout

| Stage | Check before expanding |
| --- | --- |
| Apply migration 0006 before deploying the new parser and API | Older rows still contribute their stored alignment counts. A null override field means Rua did not capture reasons at ingestion. [Migration](../packages/api/migrations/0006_policy_override_reasons.sql) |
| Deploy the API, job handlers, and dashboard together | Check the mixed, all-aligned, and empty cases at a fixed assessment time. Expect three, zero, and zero dual failures respectively. Only the empty case should say that no messages were reported. All three should have a null draft record. |
| Check an existing account | Confirm that a stored policy alert appears as a previous estimate and that a queued policy-ready event produces no new notification. |

## Feedback requested

- **For domain owners.** Which critical stream could a 30-day reporting window miss, and who can verify its destination and delivery deadline?
- **For API consumers.** Does any integration use `recommended`, `survival`, or a non-null DNS record to trigger a policy change? Which consumer needs to migrate alongside the dashboard?
