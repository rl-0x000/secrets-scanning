// secrets-scanning mod for Letta Code
// Permission overlay that blocks writes containing detected secrets.

export interface SecretFinding {
  type: string;
  description: string;
  line: number;
}

// --- Letta Code mod API types (minimal subset used by this mod) ---

export interface ToolEvent {
  agentId?: string | null;
  conversationId?: string | null;
  toolCallId?: string | null;
  toolName: string;
  args: Record<string, unknown>;
  cwd?: string;
  workingDirectory?: string;
  permissionMode?: string | null;
  phase?: "approval" | "execution";
}

export interface PermissionDecision {
  decision: "allow" | "alwaysAsk" | "ask" | "deny";
  reason: string;
}

export interface PermissionOverlay {
  id: string;
  description: string;
  check(event: ToolEvent): PermissionDecision | undefined;
}

// --- Event API types (0.27.17+) ---

export interface ToolEndEvent {
  agentId?: string | null;
  conversationId?: string | null;
  toolCallId?: string | null;
  toolName: string;
  status: "success" | "error";
  output: string;
}

export interface ToolEndResult {
  result: {
    status: "success" | "error";
    output: string;
  };
}

export interface ModEventContext {
  agent?: { id: string };
  sessionId?: string;
  cwd?: string;
  signal?: AbortSignal;
}

export type ToolEndHandler = (
  event: ToolEndEvent,
  context: ModEventContext,
) => ToolEndResult | undefined;

export interface ModEvents {
  on(name: "tool_end", handler: ToolEndHandler): () => void;
  off(name: string, handler: (...args: unknown[]) => unknown): void;
}

export interface LettaModApi {
  capabilities?: {
    permissions?: boolean;
    events?: { tools?: boolean };
    ui?: { panels?: boolean };
  };
  permissions?: {
    register(overlay: PermissionOverlay): () => void;
  };
  events?: ModEvents;
  ui?: {
    openPanel?(panel: PanelConfig): PanelHandle;
  };
}

// --- Panel API types (0.27.17+) ---

export interface ChalkLike {
  yellow: (text: string) => string;
  red: (text: string) => string;
  bold: (text: string) => string;
  dim: (text: string) => string;
}

export interface PanelContext {
  row: number;
  columns: number;
  chalk: ChalkLike;
}

export interface PanelHandle {
  close(): void;
  update(options?: { order?: number }): void;
}

export interface PanelConfig {
  id: string;
  order?: number;
  render(ctx: PanelContext): string;
}

interface Pattern {
  type: string;
  description: string;
  regex: RegExp;
}

// High-specificity patterns — these are almost always real secrets.
const specificPatterns: Pattern[] = [
  {
    type: "private-key",
    description: "Private key material (PEM)",
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  },
  {
    type: "aws-access-key",
    description: "AWS access key ID (AKIA*/ASIA*)",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    type: "github-token",
    description: "GitHub token (ghp_*/gho_*/ghu_*/ghs_*/ghr_*)",
    regex: /\bgh[pousr]_[a-zA-Z0-9]{36,}(?![a-zA-Z0-9])/,
  },
  {
    type: "google-api-key",
    description: "Google API key (AIza*)",
    regex: /\bAIza[0-9A-Za-z\-_]{35}(?![0-9A-Za-z\-_])/,
  },
  {
    type: "slack-token",
    description: "Slack token (xoxb-*/xoxp-*/xoxa-*/xoxr-*/xoxs-*)",
    regex: /\bxox[baprs]-[a-zA-Z0-9-]{10,}(?![a-zA-Z0-9-])/,
  },
  {
    type: "stripe-secret-key",
    description: "Stripe secret key (sk_live_*)",
    regex: /\bsk_live_[a-zA-Z0-9]{24,}(?![a-zA-Z0-9])/,
  },
  {
    type: "huggingface-token",
    description: "Hugging Face token (hf_*)",
    regex: /\bhf_[a-zA-Z0-9]{30,}\b/,
  },
  {
    type: "letta-access-token",
    description: "Letta access token (at-let-*)",
    regex: /\bat-let-[0-9a-f]{64}\b/i,
  },
  {
    type: "letta-refresh-token",
    description: "Letta refresh token (rt-let-*)",
    regex: /\brt-let-[0-9a-f]{64}\b/i,
  },
  { type: "openai-api-key", description: "OpenAI API key (sk-*)", regex: /\bsk-[a-zA-Z0-9]{48}\b/ },
  {
    type: "openai-project-key",
    description: "OpenAI project key (sk-proj-*)",
    regex: /\bsk-proj-[a-zA-Z0-9_-]{20,}(?![a-zA-Z0-9_-])/,
  },
  {
    type: "anthropic-api-key",
    description: "Anthropic API key (sk-ant-*)",
    regex: /\bsk-ant-[a-zA-Z0-9_-]{50,}(?![a-zA-Z0-9_-])/,
  },
  {
    type: "gitlab-token",
    description: "GitLab token (glpat-*)",
    regex: /\bglpat-[a-zA-Z0-9_-]{20}(?![a-zA-Z0-9_-])/,
  },
  {
    type: "jwt",
    description: "JWT token (eyJ...)",
    regex: /\beyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/,
  },
  {
    type: "connection-string",
    description: "Connection string with embedded credentials",
    regex: /(?:postgresql|postgres|mongodb|redis|amqps|amqp|mysql):\/\/[^\s:"]+:[^\s@"']+@[^\s:"]+/,
  },
  {
    type: "netlify-token",
    description: "Netlify token (nfp_*)",
    regex: /\bnfp_[a-zA-Z0-9]{20,}\b/,
  },
  {
    type: "github-fine-grained-pat",
    description: "GitHub fine-grained PAT (github_pat_*)",
    regex: /\bgithub_pat_[a-zA-Z0-9_]{82}\b/,
  },
  // .env format: KEY=VALUE (no quotes, start of line)
  {
    type: "env-file-secret",
    description: "Secret in .env format (KEY=VALUE)",
    regex:
      /^(?:API_?KEY|SECRET|TOKEN|PASSWORD|AWS_?ACCESS_?KEY)\s*=\s*(?:[^"'\s]{8,}|["'][^"']{8,}["'])/i,
  },
  {
    type: "authorization-header",
    description: "Authorization header with credentials (Bearer/Basic)",
    regex: /\bAuthorization["']?\s*:\s*["']?(?:Bearer|Basic)\s+[^\s"']{8,}/i,
  },
];

// Generic credential assignment — catches password = "..." etc.
// Requires at least 8 chars in the value to avoid short false positives.
const credentialAssignmentPattern: Pattern = {
  type: "credential-assignment",
  description: "Hardcoded credential assignment",
  regex:
    /\b(?:password|passwd|pwd|secret|api_key|apikey|api-key|access_token|auth_token|private_key|authorization)["']?\s*[:=]\s*(?:["'][^"']{8,}["']|[^\s"';,]{8,})/i,
};

// Placeholder values that should not be flagged as secrets.
const placeholderPattern =
  /\b(?:YOUR_[A-Z_]+|EXAMPLE_[A-Z_]+|PLACEHOLDER|CHANGEME|xxx+|REPLACE_[A-Z_]+)\b/i;

// HTTP header keys that are safe — not credential-related.
const SAFE_HEADER_KEYS = new Set([
  "user-agent",
  "accept",
  "accept-language",
  "accept-encoding",
  "content-type",
  "content-length",
  "origin",
  "referer",
  "host",
  "connection",
  "cache-control",
  "pragma",
  "x-requested-with",
]);

function extractHeaderKey(line: string): string | null {
  const m = line.match(/["']([A-Za-z][A-Za-z0-9-]{0,63})["']\s*:\s*["'][^"']+/);
  if (!m) return null;
  return m[1].toLowerCase();
}

function looksLikeEnvVarName(value: string): boolean {
  return /^[A-Z][A-Z0-9_]*$/.test(value) && value.includes("_");
}

// Check if a value looks like a code reference (process.env.X, config.X, etc.)
// rather than a hardcoded literal secret.
function looksLikeCodeRef(value: string): boolean {
  return /^(?:process\.env|os\.environ|os\.Getenv|System\.getenv|getenv\(|ENV\[|config\.|settings\.)/.test(
    value,
  );
}

// Extract the secret value from a match — works for both quoted and unquoted formats.
function extractValue(matchStr: string): string | null {
  let m = matchStr.match(/["']([^"']+)["']/);
  if (m) return m[1];
  m = matchStr.match(/[:=]\s*([^\s"';,]+)/);
  if (m) return m[1];
  return null;
}

// Check if a match's value is a false positive (placeholder, env var name, or code reference).
function isFalsePositiveValue(matchStr: string): boolean {
  const value = extractValue(matchStr);
  if (!value) return false;
  return placeholderPattern.test(value) || looksLikeEnvVarName(value) || looksLikeCodeRef(value);
}

// Check if a file path looks like a test file.
function isTestFile(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, "/");
  return (
    normalized.includes(".test.") ||
    normalized.includes(".spec.") ||
    normalized.includes("/test/") ||
    normalized.includes("/tests/") ||
    normalized.startsWith("test/") ||
    normalized.startsWith("tests/") ||
    normalized.includes("__tests__/") ||
    normalized.includes("test-utils") ||
    normalized.includes("/test-") ||
    normalized.startsWith("test-") ||
    normalized.includes(".fixture.") ||
    normalized.includes(".mock.")
  );
}

// Check if a line starts with a comment marker (//, #, *, --, /*, <!--).
// Used to skip credential-assignment false positives in comments and docs.
function isCommentLine(line: string): boolean {
  return /^\s*(?:\/\/|#|\/\*|\*|--|<!--)/.test(line);
}

const TEST_FILE_APPROVAL_TTL_MS = 5 * 60 * 1000;

const pendingTestFileApprovals = new Map<
  string,
  {
    signature: string;
    expiresAt: number;
  }
>();

function cleanupExpiredApprovals(now = Date.now()): void {
  for (const [key, approval] of pendingTestFileApprovals) {
    if (approval.expiresAt <= now) pendingTestFileApprovals.delete(key);
  }
}

function contentSignature(
  toolName: string,
  filePath: string | undefined,
  contents: string[],
): string {
  return JSON.stringify({ toolName, filePath: filePath ?? null, contents });
}

function approvalKey(event: ToolEvent, signature: string): string | null {
  if (typeof event.toolCallId === "string" && event.toolCallId.length > 0) {
    return [event.agentId ?? "", event.conversationId ?? "", event.toolCallId].join(":");
  }

  // Some runtimes may not provide toolCallId. Keep the fallback scoped to the
  // conversation and exact content signature; if conversationId is also absent,
  // fail closed during execution because approval cannot be correlated safely.
  if (typeof event.conversationId === "string" && event.conversationId.length > 0) {
    return [event.agentId ?? "", event.conversationId, signature].join(":");
  }

  return null;
}

function pendingApprovalReason(reason: string): string {
  return `${reason} Test fixture secret was not approved in the approval phase.`;
}

// --- Panel state (0.27.17+) ---
// When non-null, the panel renders this warning in the TUI status bar.
let panelWarning: string | null = null;
let panelHandle: PanelHandle | null = null;
let warningTimeoutId: ReturnType<typeof setTimeout> | null = null;

const PANEL_WARNING_TTL_MS = 30_000;

function setPanelWarning(warning: string): void {
  panelWarning = warning;
  panelHandle?.update();
  if (warningTimeoutId) clearTimeout(warningTimeoutId);
  warningTimeoutId = setTimeout(() => {
    panelWarning = null;
    panelHandle?.update();
    warningTimeoutId = null;
  }, PANEL_WARNING_TTL_MS);
}

function clearPanelWarning(): void {
  if (warningTimeoutId) {
    clearTimeout(warningTimeoutId);
    warningTimeoutId = null;
  }
  panelWarning = null;
}

// --- tool_end state ---
// Populated by check() when secrets are detected, consumed by the tool_end
// event handler to append remediation advice to the tool result.
let lastScanFindings: SecretFinding[] = [];
let lastScanFilePath: string | undefined;

// Maps secret pattern type to specific remediation advice for the model.
const REMEDIATION_ADVICE: Record<string, string> = {
  "private-key":
    "Load the private key from a file path stored in an environment variable (e.g., process.env.SSH_PRIVATE_KEY_PATH) or a secrets manager.",
  "aws-access-key":
    "Use process.env.AWS_ACCESS_KEY_ID and process.env.AWS_SECRET_ACCESS_KEY. Load credentials from ~/.aws/credentials or IAM roles.",
  "github-token": "Use process.env.GITHUB_TOKEN or process.env.GH_TOKEN instead.",
  "google-api-key": "Use process.env.GOOGLE_API_KEY instead.",
  "slack-token": "Use process.env.SLACK_TOKEN instead.",
  "stripe-secret-key": "Use process.env.STRIPE_SECRET_KEY instead.",
  "huggingface-token": "Use process.env.HUGGINGFACE_TOKEN instead.",
  "letta-access-token": "Use process.env.LETTA_ACCESS_TOKEN instead.",
  "letta-refresh-token": "Use process.env.LETTA_REFRESH_TOKEN instead.",
  "openai-api-key": "Use process.env.OPENAI_API_KEY instead.",
  "openai-project-key": "Use process.env.OPENAI_API_KEY instead.",
  "anthropic-api-key": "Use process.env.ANTHROPIC_API_KEY instead.",
  "gitlab-token": "Use process.env.GITLAB_TOKEN instead.",
  jwt: "Generate JWTs at runtime using a signing key loaded from an environment variable. Never hardcode JWTs.",
  "connection-string":
    "Use an environment variable for the connection string (e.g., process.env.DATABASE_URL) with credentials redacted.",
  "netlify-token": "Use process.env.NETLIFY_TOKEN instead.",
  "github-fine-grained-pat": "Use process.env.GITHUB_TOKEN instead.",
  "env-file-secret":
    "Load secrets from environment variables or a .env file (not committed to git).",
  "authorization-header":
    "Load the token from an environment variable (e.g., process.env.AUTH_TOKEN) instead of hardcoding.",
  "credential-assignment": "Use process.env.<VARIABLE_NAME> instead of hardcoding the value.",
};

function generateRemediation(findings: SecretFinding[]): string {
  const tips = findings.map((f) => {
    const advice = REMEDIATION_ADVICE[f.type];
    if (advice) return `  - ${f.description}: ${advice}`;
    return `  - ${f.description}: Use an environment variable reference instead of hardcoding.`;
  });
  return `Suggested fix:\n${tips.join("\n")}`;
}

function handleToolEnd(event: ToolEndEvent): ToolEndResult | undefined {
  if (event.toolName !== "Write" && event.toolName !== "Edit" && event.toolName !== "MultiEdit") {
    return undefined;
  }

  // Case 1: Write was denied due to secrets — append remediation advice.
  // This is a fallback for edge cases where the tool_end event fires for
  // denied writes (e.g., execution-phase denials). In the normal denial
  // flow, the remediation advice is already included in the denial reason.
  if (
    event.status === "error" &&
    event.output.includes("Potential secrets") &&
    !event.output.includes("Suggested fix:")
  ) {
    if (lastScanFindings.length > 0) {
      const remediation = generateRemediation(lastScanFindings);
      return {
        result: {
          status: "error",
          output: `${event.output}\n\n${remediation}`,
        },
      };
    }
  }

  // Case 2: Write succeeded (approved test file) — append a warning.
  if (event.status === "success" && lastScanFindings.length > 0) {
    const details = lastScanFindings.map((f) => `L${f.line}: ${f.description}`).join(", ");
    const location = lastScanFilePath ? ` in ${lastScanFilePath}` : "";
    return {
      result: {
        status: "success",
        output: `${event.output}\n\nWarning: This file contains hardcoded secrets${location}: ${details}. Ensure this file is in .gitignore and not committed.`,
      },
    };
  }

  return undefined;
}

const allPatterns = [...specificPatterns, credentialAssignmentPattern];

// Pre-compile global regexes once at module load (matchAll requires the g flag).
const compiledPatterns = allPatterns.map((p) => ({
  type: p.type,
  description: p.description,
  globalRegex: p.regex.global ? p.regex : new RegExp(p.regex.source, `${p.regex.flags}g`),
}));

export function scanForSecrets(content: string): SecretFinding[] {
  if (!content) return [];

  const lines = content.split("\n");
  const findings: SecretFinding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineFindings: SecretFinding[] = [];

    // P3-6: Compute header key once per line, not per match.
    const headerKey = extractHeaderKey(line);
    // P3-3: Skip credential-assignment in comment lines.
    const isComment = isCommentLine(line);

    for (const pattern of compiledPatterns) {
      const matches = line.matchAll(pattern.globalRegex);

      for (const match of matches) {
        if (placeholderPattern.test(match[0])) continue;

        if (pattern.type === "credential-assignment") {
          if (isComment) continue;
          // HTTP header allowlist — skip if line is a safe HTTP header.
          if (headerKey && SAFE_HEADER_KEYS.has(headerKey)) continue;
          if (isFalsePositiveValue(match[0])) continue;
        }

        if (pattern.type === "env-file-secret") {
          if (isFalsePositiveValue(match[0])) continue;
        }

        if (pattern.type === "authorization-header") {
          // Extract the token after Bearer/Basic and check for false positives.
          const tokenMatch = match[0].match(/(?:Bearer|Basic)\s+([^\s"']+)/);
          if (tokenMatch) {
            if (looksLikeCodeRef(tokenMatch[1])) continue;
            if (placeholderPattern.test(tokenMatch[1])) continue;
          }
        }

        lineFindings.push({ type: pattern.type, description: pattern.description, line: i + 1 });
      }
    }

    // If a specific pattern matched on this line, skip the generic
    // credential-assignment finding to avoid double-reporting.
    const hasSpecific = lineFindings.some((f) => f.type !== "credential-assignment");
    if (hasSpecific) {
      findings.push(...lineFindings.filter((f) => f.type !== "credential-assignment"));
    } else {
      findings.push(...lineFindings);
    }
  }

  return findings;
}

// --- Mod activation ---

export default function activate(letta: LettaModApi): (() => void) | undefined {
  if (!letta.capabilities?.permissions || !letta.permissions) return;

  // Register a TUI panel for secret warnings (0.27.17+).
  // Feature-detect: on older versions without openPanel, the mod works
  // exactly as before — just without the visual warning in the status bar.
  if (letta.capabilities?.ui?.panels && typeof letta.ui?.openPanel === "function") {
    panelHandle = letta.ui.openPanel({
      id: "secrets-scanner",
      order: 1,
      render: (ctx: PanelContext): string => {
        if (!panelWarning) return "";
        return ctx.chalk.yellow(panelWarning);
      },
    });
  }

  // Register tool_end event handler for remediation advice (0.27.17+).
  // Feature-detect: on older versions without events.tools, the mod works
  // exactly as before — just without remediation advice in the tool result.
  let unregisterToolEnd: (() => void) | undefined;
  if (letta.capabilities?.events?.tools && letta.events) {
    unregisterToolEnd = letta.events.on("tool_end", handleToolEnd);
  }

  const unregister = letta.permissions.register({
    id: "secrets-scanning",
    description:
      "Blocks writes containing detected secrets (API keys, tokens, private keys, credential assignments).",
    check(event: ToolEvent) {
      // Clear any previous panel warning and scan state from a prior tool call.
      clearPanelWarning();
      lastScanFindings = [];
      lastScanFilePath = undefined;

      if (event.toolName !== "Write" && event.toolName !== "Edit" && event.toolName !== "MultiEdit")
        return undefined;

      // Collect all content strings to scan from the tool call.
      const contents: string[] = [];

      if (event.toolName === "Write") {
        const raw = event.args?.content;
        if (typeof raw === "string") contents.push(raw);
      } else if (event.toolName === "Edit") {
        const raw = event.args?.new_string;
        if (typeof raw === "string") contents.push(raw);
      } else if (event.toolName === "MultiEdit") {
        const edits = event.args?.edits;
        if (Array.isArray(edits)) {
          for (const edit of edits) {
            if (typeof edit === "object" && edit !== null) {
              const raw = (edit as Record<string, unknown>).new_string;
              if (typeof raw === "string") contents.push(raw);
            }
          }
        }
      }

      if (contents.length === 0) return undefined;

      const rawPath = event.args?.file_path;
      const filePath = typeof rawPath === "string" ? rawPath : undefined;

      let findings: SecretFinding[];
      try {
        findings = contents.flatMap((c) => scanForSecrets(c));
      } catch {
        return {
          decision: "deny" as const,
          reason: "Secret scanner encountered an error; blocking write as a precaution.",
        };
      }
      if (findings.length === 0) return undefined;

      // Store findings for the tool_end event handler.
      lastScanFindings = findings;
      lastScanFilePath = filePath;

      const location = filePath ? ` in ${filePath}` : "";
      const details = findings.map((f) => `L${f.line}: ${f.description}`).join(", ");
      const isTest = filePath ? isTestFile(filePath) : false;
      const remediation = generateRemediation(findings);
      const reason = `Potential secrets${location}: ${details}. Remove or replace with environment variable references before writing.\n\n${remediation}`;

      if (!isTest) {
        return {
          decision: "deny" as const,
          reason,
        };
      }

      cleanupExpiredApprovals();

      const signature = contentSignature(event.toolName, filePath, contents);
      const key = approvalKey(event, signature);

      if (event.phase === "approval") {
        if (key) {
          pendingTestFileApprovals.set(key, {
            signature,
            expiresAt: Date.now() + TEST_FILE_APPROVAL_TTL_MS,
          });
        }

        return {
          decision: "alwaysAsk" as const,
          reason,
        };
      }

      if (event.phase === "execution") {
        const pending = key ? pendingTestFileApprovals.get(key) : undefined;
        if (key && pending?.signature === signature && pending.expiresAt > Date.now()) {
          pendingTestFileApprovals.delete(key);
          // Show panel warning only when the write is actually allowed.
          setPanelWarning(`\u26A0 Secrets${location}: ${details}`);
          return {
            decision: "allow" as const,
            reason: "Approved test fixture secret from approval phase.",
          };
        }

        return {
          decision: "deny" as const,
          reason: pendingApprovalReason(reason),
        };
      }

      return {
        decision: "deny" as const,
        reason: pendingApprovalReason(reason),
      };
    },
  });

  return () => {
    unregister();
    unregisterToolEnd?.();
    clearPanelWarning();
    panelHandle?.close();
    panelHandle = null;
    lastScanFindings = [];
    lastScanFilePath = undefined;
  };
}
