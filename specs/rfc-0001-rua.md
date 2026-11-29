# RFC 0001 — Rua, a shared DMARC reporting service

Draft for review · Design baseline `588533e`

Give each domain its own report address and run one shared service that turns DMARC reports into a sender history, alerts, and a policy recommendation. One operator should be able to run Rua for a handful of domain owners on free-tier infrastructure. Review whether that scale justifies running report jobs alongside the dashboard and whether 30 days gives owners enough time to investigate an original attachment.

## What a domain owner gets

A domain owner publishes a `rua` address in DNS to ask mail receivers for aggregate reports. In Rua’s sample report, one IP accounts for seven messages on which neither SPF nor DKIM authenticated a domain aligned with the visible From address. An owner reading that XML still has to work out whether the IP is new, who operates it, and what to investigate.

The owner signs in by email, adds Rua’s address to their DMARC record, and proves control of the domain with a separate TXT record. They can see sources grouped by provider, open a report to inspect individual rows, and receive alerts by email or signed webhook. Owners who send through Resend can connect their account to see daily delivery, bounce, and complaint counts. The owner decides which DNS changes to publish.

## How a report reaches the right account

1. **Route the email.** Resend accepts mail for Rua’s reporting domain. The API verifies the inbound webhook signature, looks up the account by the recipient address, and hands the email ID to Inngest. The address selects the tenant even when the XML names a different domain.
2. **Store and parse the attachment.** A job saves the original in private Supabase Storage and passes its key between steps. The parser accepts plain XML, gzip, or a ZIP containing one XML file. It caps input at 5 MiB and expanded output at 50 MiB. Postgres stores the report and its rows in one transaction. A unique key on domain, reporting organization, and report ID keeps redelivery from doubling the counts.
3. **Identify the sources.** Rua looks up each IP’s network and checks that any reverse DNS name it uses resolves back to that IP. If every observed message from a source aligns through SPF or DKIM, Rua labels it an aligned sender. For the remaining sources, it labels providers on its forwarding list as known forwarders and marks other sources unknown. An unknown source with mail that fails both checks can trigger a spoofing alert.

Postgres enforces row-level security for the request API. Each transaction carries the signed-in account’s ID. Jobs use a separate role with cross-account access to route reports and audit domains. If a daily check can no longer verify the ownership token, Rua hides the domain’s reports until the owner verifies again. [Tenant transaction](../packages/api/src/db/tenant.ts) · [Isolation tests](../packages/api/test/isolation.test.ts)

## What drives the recommendation

Rua calculates the share of the last 30 days’ reported volume from aligned senders or known forwarders. At 99.5% or above, it recommends `p=reject` if no unknown source with a double failure appeared in the past 14 days. Otherwise it recommends `p=quarantine` at 99% or above and `p=none` below that or when there are no reports. The dashboard shows the latest reported policy and a suggested DNS record.

The daily audit also checks SPF, DMARC, DKIM selectors seen in reports, MTA-STS, TLS reporting, and BIMI. Its first snapshot establishes a baseline. If a later check finds a new medium- or high-severity issue, Rua sends the owner the finding and a suggested fix.

## Operating trade-offs

- **One deployment.** The Hono API, React dashboard, and Inngest job handlers share one Render service. Inngest schedules and retries work. A dedicated worker would isolate report processing from dashboard traffic at the cost of a second deployment. With the shared process, a service outage delays both.
- **A limited replay window.** Original attachments let the operator investigate a parser discrepancy. Daily cleanup removes attachments linked to parsed reports once they are older than 30 days. After cleanup, the operator can inspect the parsed rows but can no longer recover a field the parser omitted.

## Proposed rollout

| Stage | Check before expanding |
| --- | --- |
| Verify one operator-owned domain and collect reports | Replay the bundled Google fixture twice. The account should see one report totaling 419 messages. A second account should have no access to its rows. [Ingestion test](../packages/api/test/ingest.test.ts) |
| Exercise source alerts on that domain | Confirm that a new source produces one stored alert and that the configured webhook receives a signed payload. [Alert tests](../packages/api/test/alerts.test.ts) |
| Invite the first tenant | Confirm that the tenant receives a report at its own address, can read its first DNS audit, and can inspect the policy recommendation. A tenant can stop future reporting to Rua by removing its address from the DMARC record. |

## Feedback requested

- **For the operator.** During the pilot’s busiest reporting interval, do dashboard requests slow enough to justify running a separate worker?
- **For domain owners.** When you last investigated an unexpected sender, how old was the report by the time you needed the original attachment? Would 30 days have covered it?
