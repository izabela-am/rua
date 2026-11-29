import type { VerifyJwt } from "./auth.js";
import type { FetchText } from "./audit/extras.js";
import type { Db } from "./db/client.js";
import type { EventSink } from "./inngest/client.js";
import type { AsnTable } from "./intel/asn.js";
import type { Providers } from "./intel/providers.js";
import type { Keyring } from "./lib/crypto.js";
import type { Resolver } from "./lib/dns.js";
import type { Mailer } from "./lib/mailer.js";
import type { PostWebhook } from "./lib/safe-url.js";
import type { InboundMail } from "./lib/inbound.js";
import type { RawStore } from "./lib/storage.js";
import type { VerifyWebhook } from "./routes/hooks.js";

export type Deps = {
  appDb: Db;
  workerDb: Db;
  verifyJwt: VerifyJwt;
  resolver: Resolver;
  reportsDomain: string;
  events: EventSink;
  verifyInbound: VerifyWebhook;
  mail: InboundMail;
  store: RawStore;
  asn: AsnTable;
  providers: Providers;
  now: () => Date;
  keyring: Keyring;
  mailer: Mailer;
  postWebhook: PostWebhook;
  verifyTenant: (secret: string) => VerifyWebhook;
  publicUrl: string;
  /** Fetches small public text files (MTA-STS policies) through the SSRF guard. */
  fetchText: FetchText;
};
