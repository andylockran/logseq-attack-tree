import type { StrideLetter } from "./model.js";

export type ThreatFramework = "MITRE ATT&CK" | "MITRE ATLAS" | "CWE";

export interface ThreatCatalogEntry {
  id: string;
  name: string;
  framework: ThreatFramework;
  tactic: string;
  stride: StrideLetter[];
  summary: string;
  d3fendHint: string;
  url: string;
  keywords: string[];
}

export const THREAT_CATALOG: readonly ThreatCatalogEntry[] = [
  // --- MITRE ATT&CK (Cloud / AWS Serverless / Enterprise) ---
  {
    id: "T1190",
    name: "Exploit Public-Facing Application",
    framework: "MITRE ATT&CK",
    tactic: "Initial Access",
    stride: ["S", "T", "E"],
    summary: "Exploit exposed API Gateways, webhooks, or Node.js handlers via injection, SSRF, or auth bypass.",
    d3fendHint: "Enforce API Gateway authorizers, WAF rules, and strict schema validation (e.g., valibot/Zod).",
    url: "https://attack.mitre.org/techniques/T1190/",
    keywords: ["api gateway", "webhook", "public", "http", "injection", "ssrf", "handler"],
  },
  {
    id: "T1195.002",
    name: "Compromise Software Supply Chain",
    framework: "MITRE ATT&CK",
    tactic: "Initial Access",
    stride: ["T", "I", "E"],
    summary: "Malicious npm packages, floating GitHub #main refs, third-party Lambda layers, or compromised agent kits.",
    d3fendHint: "Pin dependencies & layers to immutable SHAs/digests, run npm ci + SCA/SBOM (OpenSSF GUAC).",
    url: "https://attack.mitre.org/techniques/T1195/002/",
    keywords: ["npm", "supply chain", "package", "layer", "kit", "dependency", "lockfile", "github", "main"],
  },
  {
    id: "T1078.004",
    name: "Valid Accounts: Cloud Accounts",
    framework: "MITRE ATT&CK",
    tactic: "Initial Access / Privilege Escalation",
    stride: ["S", "E"],
    summary: "Abuse stolen IAM credentials, API tokens, or forged JWTs to impersonate legitimate cloud principals.",
    d3fendHint: "Enforce short-lived scoped tokens, cryptographic JWT validation (iss/aud/exp), and MFA/IAM policies.",
    url: "https://attack.mitre.org/techniques/T1078/004/",
    keywords: ["iam", "jwt", "token", "oauth", "cognito", "account", "spoofing", "bearer", "pat"],
  },
  {
    id: "T1648",
    name: "Serverless Execution",
    framework: "MITRE ATT&CK",
    tactic: "Execution",
    stride: ["T", "E"],
    summary: "Execute adversary-controlled code inside AWS Lambda or serverless functions.",
    d3fendHint: "Enable Lambda Code Signing, dedicated per-function least-privilege IAM roles, and PermissionsBoundary.",
    url: "https://attack.mitre.org/techniques/T1648/",
    keywords: ["lambda", "serverless", "function", "fargate", "execution", "wrapper"],
  },
  {
    id: "T1059",
    name: "Command and Scripting Interpreter",
    framework: "MITRE ATT&CK",
    tactic: "Execution",
    stride: ["T", "E"],
    summary: "Arbitrary shell or script execution via Node.js child_process.exec, eval, or unsafe template engines.",
    d3fendHint: "Eliminate shell interpolation (use execFile with strict allowlists) and ban eval/Function constructors.",
    url: "https://attack.mitre.org/techniques/T1059/",
    keywords: ["child_process", "exec", "shell", "command", "rce", "eval", "bash", "node"],
  },
  {
    id: "T1098",
    name: "Account Manipulation",
    framework: "MITRE ATT&CK",
    tactic: "Persistence / Privilege Escalation",
    stride: ["E", "T"],
    summary: "Modify IAM roles, attach policies (iam:PassRole / iam:AttachRolePolicy), or widen trust relationships.",
    d3fendHint: "Deny iam:* on application Lambda roles and enforce org SCPs + IAM Permission Boundaries.",
    url: "https://attack.mitre.org/techniques/T1098/",
    keywords: ["iam", "passrole", "attachrolepolicy", "policy", "escalation", "role", "admin"],
  },
  {
    id: "T1611",
    name: "Escape to Host",
    framework: "MITRE ATT&CK",
    tactic: "Privilege Escalation",
    stride: ["E", "I"],
    summary: "Break out of a container or microVM (e.g., symlink mount escape or sbx cp traversal) onto the host OS.",
    d3fendHint: "Keep sandbox runtime patched (sbx >= 0.55.0), mount minimal clean git worktrees, never mount $HOME.",
    url: "https://attack.mitre.org/techniques/T1611/",
    keywords: ["escape", "sandbox", "docker", "sbx", "microvm", "container", "symlink", "host", "mount"],
  },
  {
    id: "T1552",
    name: "Unsecured Credentials",
    framework: "MITRE ATT&CK",
    tactic: "Credential Access",
    stride: ["I"],
    summary: "Harvest AWS STS credentials or plaintext API keys from Lambda process.env or host-side proxy leaks.",
    d3fendHint: "Fetch secrets at runtime via Secrets Manager/KMS, enforce proxy domain pinning, sanitize errors.",
    url: "https://attack.mitre.org/techniques/T1552/",
    keywords: ["process.env", "env", "secret", "sts", "api key", "token", "proxy", "credentials", "sbx"],
  },
  {
    id: "T1552.001",
    name: "Unsecured Credentials: Credentials In Files",
    framework: "MITRE ATT&CK",
    tactic: "Credential Access",
    stride: ["I"],
    summary: "Read plaintext secrets from .env files, ~/.aws/credentials, ~/.ssh keys, or /tmp warm-container artifacts.",
    d3fendHint: "Keep .env and host credentials out of mounted workspaces; store secrets in Keychain or Secrets Manager.",
    url: "https://attack.mitre.org/techniques/T1552/001/",
    keywords: [".env", "ssh", "aws", "files", "tmp", "disk", "keychain", "hardcoded"],
  },
  {
    id: "T1552.005",
    name: "Unsecured Credentials: Cloud Instance Metadata API",
    framework: "MITRE ATT&CK",
    tactic: "Credential Access",
    stride: ["I"],
    summary: "Steal IAM role credentials from EC2 IMDS (169.254.169.254) via SSRF (note: Lambda uses process.env instead).",
    d3fendHint: "Enforce IMDSv2 (HttpTokens=required, hop limit 1) on EC2/ECS hosts.",
    url: "https://attack.mitre.org/techniques/T1552/005/",
    keywords: ["imds", "169.254.169.254", "metadata", "ec2", "ssrf"],
  },
  {
    id: "T1562.008",
    name: "Impair Defenses: Disable or Modify Cloud Logs",
    framework: "MITRE ATT&CK",
    tactic: "Defense Evasion",
    stride: ["R"],
    summary: "Delete CloudWatch log groups, disable CloudTrail, or exploit audit blind spots to hide credential theft.",
    d3fendHint: "Use immutable org-level CloudTrail, deny logs:Delete* on function roles, monitor external provider logs.",
    url: "https://attack.mitre.org/techniques/T1562/008/",
    keywords: ["logs", "cloudtrail", "cloudwatch", "repudiation", "audit", "delete", "blindspot"],
  },
  {
    id: "T1580",
    name: "Cloud Infrastructure Discovery",
    framework: "MITRE ATT&CK",
    tactic: "Discovery",
    stride: ["I"],
    summary: "Enumerate AWS IAM roles, S3 buckets, DynamoDB tables, SQS queues, or Lambda configs using stolen creds.",
    d3fendHint: "Deny List*/Describe* wildcards on application roles and enable GuardDuty IAM anomaly alerts.",
    url: "https://attack.mitre.org/techniques/T1580/",
    keywords: ["discovery", "enumerate", "list", "describe", "cloud", "aws", "recon"],
  },
  {
    id: "T1530",
    name: "Data from Cloud Storage",
    framework: "MITRE ATT&CK",
    tactic: "Collection",
    stride: ["I"],
    summary: "Read sensitive PII or backups from S3 buckets or DynamoDB tables via over-privileged IAM roles.",
    d3fendHint: "Scope IAM policies to exact bucket prefixes/table ARNs, add resource policies and KMS CMK encryption.",
    url: "https://attack.mitre.org/techniques/T1530/",
    keywords: ["s3", "dynamodb", "bucket", "table", "pii", "storage", "data", "read", "scan"],
  },
  {
    id: "T1041",
    name: "Exfiltration Over C2 Channel",
    framework: "MITRE ATT&CK",
    tactic: "Exfiltration",
    stride: ["I"],
    summary: "Send stolen process.env credentials or PII over unrestricted outbound HTTPS from a Lambda or sandbox.",
    d3fendHint: "Run internal Lambdas in private VPC subnets with zero internet egress + VPC Gateway Endpoints.",
    url: "https://attack.mitre.org/techniques/T1041/",
    keywords: ["exfiltration", "egress", "https", "outbound", "vpc", "c2", "phone home"],
  },
  {
    id: "T1048.003",
    name: "Exfiltration Over Unencrypted Non-C2 Protocol (DNS)",
    framework: "MITRE ATT&CK",
    tactic: "Exfiltration",
    stride: ["I"],
    summary: "Encode secrets into DNS query labels to bypass HTTP/S egress allowlists (e.g., CVE-2026-12039).",
    d3fendHint: "Restrict recursive DNS egress, monitor high-entropy DNS labels, and keep secrets out of sandboxes.",
    url: "https://attack.mitre.org/techniques/T1048/003/",
    keywords: ["dns", "tunneling", "exfil", "egress", "bypass", "label", "sbx"],
  },
  {
    id: "T1496",
    name: "Resource Hijacking (Denial of Wallet)",
    framework: "MITRE ATT&CK",
    tactic: "Impact",
    stride: ["D"],
    summary: "Drain AWS Serverless or AI provider billing budgets via crypto-mining, runaway loops, or stolen API keys.",
    d3fendHint: "Enforce ReservedConcurrentExecutions, short timeouts, hard AI spend caps, and AWS Budgets alarms.",
    url: "https://attack.mitre.org/techniques/T1496/",
    keywords: ["denial of wallet", "billing", "cost", "budget", "quota", "mining", "concurrency"],
  },
  {
    id: "T1499",
    name: "Endpoint Denial of Service",
    framework: "MITRE ATT&CK",
    tactic: "Impact",
    stride: ["D"],
    summary: "Exhaust availability via Node.js ReDoS event-loop blocking, S3->Lambda recursive loops, or infinite Step Function retries.",
    d3fendHint: "Add API Gateway throttling/WAF, bound Step Function retries with Catch->DLQ, and separate S3 output buckets.",
    url: "https://attack.mitre.org/techniques/T1499/",
    keywords: ["dos", "redos", "regex", "loop", "recursive", "retry", "throttle", "step functions", "dlq"],
  },

  // --- MITRE ATLAS (AI / Agentic Threats) ---
  {
    id: "AML.T0051",
    name: "LLM Prompt Injection",
    framework: "MITRE ATLAS",
    tactic: "Execution",
    stride: ["T", "E"],
    summary: "Crafted instructions hijack an AI agent's control flow to run unintended shell commands or tool calls.",
    d3fendHint: "Isolate agent execution in patched microVMs, restrict tool permissions, and require approval for sensitive actions.",
    url: "https://atlas.mitre.org/techniques/AML.T0051",
    keywords: ["prompt injection", "llm", "ai", "agent", "hijack", "tool", "atlas"],
  },
  {
    id: "AML.T0051.001",
    name: "LLM Prompt Injection: Indirect",
    framework: "MITRE ATLAS",
    tactic: "Execution",
    stride: ["T", "E", "I"],
    summary: "Hidden instructions inside repo files, PR diffs, READMEs, web pages, or MCP responses hijack coding agents.",
    d3fendHint: "Treat all external repo/MCP content as untrusted data; review workspace diffs & .git/hooks before host runs.",
    url: "https://atlas.mitre.org/techniques/AML.T0051.001",
    keywords: ["indirect", "prompt", "readme", "pr", "mcp", "repo", "web", "agent"],
  },
  {
    id: "AML.T0010",
    name: "ML Supply Chain Compromise",
    framework: "MITRE ATLAS",
    tactic: "Initial Access",
    stride: ["T", "I"],
    summary: "Poisoned third-party agent kits, skills, MCP servers, or model weights introduce backdoors into AI workflows.",
    d3fendHint: "Pin kits/MCP servers by immutable digest, audit manifests on update, and scan skills with snyk-agent-scan.",
    url: "https://atlas.mitre.org/techniques/AML.T0010",
    keywords: ["kit", "skill", "mcp", "model", "ai supply chain", "plugin", "sbx"],
  },
  {
    id: "AML.T0054",
    name: "LLM Jailbreak",
    framework: "MITRE ATLAS",
    tactic: "Defense Evasion",
    stride: ["E", "T"],
    summary: "Bypass system-prompt guardrails to coerce an AI agent into violating policy boundaries.",
    d3fendHint: "Never rely on prompt instructions as a security boundary; enforce hard OS, IAM, and proxy controls.",
    url: "https://atlas.mitre.org/techniques/AML.T0054",
    keywords: ["jailbreak", "guardrail", "bypass", "llm", "system prompt"],
  },

  // --- CWE (High-Signal Cloud, Node.js & Authz Weaknesses) ---
  {
    id: "CWE-863",
    name: "Incorrect Authorization",
    framework: "CWE",
    tactic: "Authorization Flaw",
    stride: ["E", "I"],
    summary: "Missing or unenforced authorization checks (e.g., CVE-2026-136998 proxy domain check, over-privileged IAM roles).",
    d3fendHint: "Enforce explicit destination/resource allowlists on every request and test authorization boundaries in CI.",
    url: "https://cwe.mitre.org/data/definitions/863.html",
    keywords: ["authorization", "authz", "iam", "proxy", "domain", "permission", "cve-2026-136998"],
  },
  {
    id: "CWE-287",
    name: "Improper Authentication",
    framework: "CWE",
    tactic: "Authentication Flaw",
    stride: ["S"],
    summary: "Weak or missing caller verification (e.g., decoding JWT without verifying signature/iss/aud, Auth=None webhooks).",
    d3fendHint: "Verify cryptographic signatures, issuer, audience, and expiry using vetted libraries or Cognito/IAM authorizers.",
    url: "https://cwe.mitre.org/data/definitions/287.html",
    keywords: ["authentication", "authn", "jwt", "signature", "webhook", "spoofing"],
  },
  {
    id: "CWE-208",
    name: "Observable Timing Discrepancy",
    framework: "CWE",
    tactic: "Cryptographic Weakness",
    stride: ["S", "I"],
    summary: "Comparing secrets or bearer tokens with non-constant-time !== instead of crypto.timingSafeEqual.",
    d3fendHint: "Hash both values to fixed-length SHA-256 digests and compare with node:crypto timingSafeEqual.",
    url: "https://cwe.mitre.org/data/definitions/208.html",
    keywords: ["timing", "timingsafeequal", "bearer", "secret", "comparison", "side-channel"],
  },
  {
    id: "CWE-78",
    name: "OS Command Injection",
    framework: "CWE",
    tactic: "Injection",
    stride: ["T", "E"],
    summary: "Untrusted S3 keys, SQS fields, or HTTP params interpolated into child_process.exec shell strings.",
    d3fendHint: "Use native Node APIs or child_process.execFile with argv arrays and strict input allowlists.",
    url: "https://cwe.mitre.org/data/definitions/78.html",
    keywords: ["command injection", "exec", "shell", "s3 key", "child_process"],
  },
  {
    id: "CWE-1321",
    name: "Prototype Pollution",
    framework: "CWE",
    tactic: "Injection / Integrity",
    stride: ["T", "E"],
    summary: "Unsanitized JSON merges in Node.js overwrite __proto__/constructor properties across objects.",
    d3fendHint: "Validate payloads with strict schemas (valibot/Zod), reject __proto__/constructor keys, use Object.create(null).",
    url: "https://cwe.mitre.org/data/definitions/1321.html",
    keywords: ["prototype pollution", "__proto__", "json", "merge", "node", "javascript"],
  },
  {
    id: "CWE-1333",
    name: "Inefficient Regular Expression Complexity (ReDoS)",
    framework: "CWE",
    tactic: "Availability",
    stride: ["D"],
    summary: "Catastrophic regex backtracking blocks Node.js's single-threaded event loop until Lambda timeout.",
    d3fendHint: "Use linear-time regexes (re2 / safe patterns), cap input length, and enforce short Lambda timeouts.",
    url: "https://cwe.mitre.org/data/definitions/1333.html",
    keywords: ["redos", "regex", "backtracking", "event loop", "dos", "timeout"],
  },
  {
    id: "CWE-59",
    name: "Improper Link Resolution Before File Access (Symlink Following)",
    framework: "CWE",
    tactic: "Filesystem Escape",
    stride: ["E", "I"],
    summary: "Following untrusted symlinks across a sandbox mount or file-copy bridge to access host files (e.g., CVE-2026-77179).",
    d3fendHint: "Canonicalize and verify paths stay inside mount root with O_NOFOLLOW; patch sandbox runtime.",
    url: "https://cwe.mitre.org/data/definitions/59.html",
    keywords: ["symlink", "escape", "mount", "host", "file", "cve-2026-77179", "traversal"],
  },
  {
    id: "CWE-918",
    name: "Server-Side Request Forgery (SSRF)",
    framework: "CWE",
    tactic: "Boundary Bypass",
    stride: ["I", "E"],
    summary: "Coercing a server or Lambda to make outbound HTTP requests to internal endpoints or attacker-controlled URLs.",
    d3fendHint: "Validate URL hostnames against strict allowlists, block private RFC1918/link-local IPs, restrict VPC egress.",
    url: "https://cwe.mitre.org/data/definitions/918.html",
    keywords: ["ssrf", "fetch", "axios", "http", "internal", "metadata"],
  },
  {
    id: "CWE-834",
    name: "Excessive Iteration (Unbounded Retries / Loops)",
    framework: "CWE",
    tactic: "Availability",
    stride: ["D"],
    summary: "Infinite Step Function retries (MaxAttempts: 10000000) or S3->Lambda->S3 recursive loops causing Denial of Wallet.",
    d3fendHint: "Cap retry counts, exclude terminal 4xx errors from retries, add Catch->DLQ, and separate S3 output buckets.",
    url: "https://cwe.mitre.org/data/definitions/834.html",
    keywords: ["retry", "loop", "infinite", "step functions", "recursive", "denial of wallet"],
  },
];

/**
 * Fast, offline fuzzy search over the threat catalog ranked by ID match,
 * name match, keyword match, tactic, and summary.
 */
export function searchThreatCatalog(
  query: string,
  limit = 12,
): ThreatCatalogEntry[] {
  const cleaned = query.trim().toLowerCase();
  if (!cleaned) {
    return THREAT_CATALOG.slice(0, limit);
  }

  const tokens = cleaned.split(/\s+/).filter(Boolean);
  const scored: Array<{ entry: ThreatCatalogEntry; score: number }> = [];

  for (const entry of THREAT_CATALOG) {
    const idLower = entry.id.toLowerCase();
    const nameLower = entry.name.toLowerCase();
    const tacticLower = entry.tactic.toLowerCase();
    const frameworkLower = entry.framework.toLowerCase();
    const summaryLower = entry.summary.toLowerCase();
    const keywordsLower = entry.keywords.join(" ").toLowerCase();

    let score = 0;
    let matchedAll = true;

    for (const token of tokens) {
      let tokenScore = 0;
      if (idLower === token) tokenScore = 100;
      else if (idLower.startsWith(token)) tokenScore = 60;
      else if (idLower.includes(token)) tokenScore = 40;
      else if (nameLower.includes(token)) tokenScore = 30;
      else if (keywordsLower.includes(token)) tokenScore = 24;
      else if (tacticLower.includes(token) || frameworkLower.includes(token)) tokenScore = 16;
      else if (summaryLower.includes(token)) tokenScore = 10;

      if (tokenScore === 0) {
        matchedAll = false;
        break;
      }
      score += tokenScore;
    }

    if (matchedAll && score > 0) {
      scored.push({ entry, score });
    }
  }

  scored.sort((a, b) => b.score - a.score || a.entry.id.localeCompare(b.entry.id));
  return scored.slice(0, limit).map((s) => s.entry);
}

export function findThreatById(id: string): ThreatCatalogEntry | undefined {
  const upper = id.trim().toUpperCase();
  return THREAT_CATALOG.find((e) => e.id.toUpperCase() === upper);
}
