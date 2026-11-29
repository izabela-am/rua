export type Policy = "none" | "quarantine" | "reject";
export type Disposition = Policy | "pass";
export type PolicyOverrideReason = { type: string; comment?: string };

export type AuthResult = {
  type: "dkim" | "spf";
  domain: string;
  selector?: string;
  scope?: string;
  result: string;
};

export type AggregateRecord = {
  sourceIp: string;
  count: number;
  disposition: Disposition;
  /** policy_evaluated: the reporter's DMARC alignment verdict. */
  dkim: "pass" | "fail";
  spf: "pass" | "fail";
  headerFrom: string;
  envelopeFrom?: string;
  authResults: AuthResult[];
  policyOverrideReasons?: PolicyOverrideReason[];
};

export type AggregateReport = {
  reporter: { orgName: string; email: string; reportId: string };
  dateRange: { begin: Date; end: Date };
  policyPublished: {
    domain: string;
    p: Policy;
    sp?: Policy;
    np?: Policy;
    pct: number;
    adkim: "r" | "s";
    aspf: "r" | "s";
    testing?: "n" | "y";
    discoveryMethod?: "psl" | "treewalk";
  };
  records: AggregateRecord[];
};
