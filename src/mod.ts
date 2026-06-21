// secrets-scanning mod for Letta Code
// Permission overlay that blocks writes containing detected secrets.

export interface SecretFinding {
  type: string;
  description: string;
  line: number;
}

// --- Letta Code mod API types (minimal subset used by this mod) ---

export interface ToolEvent {
  toolName: string;
  args: Record<string, unknown>;
}

export interface PermissionDecision {
  decision: "deny";
  reason: string;
}

export interface PermissionOverlay {
  id: string;
  description: string;
  check(event: ToolEvent): PermissionDecision | undefined;
}

export interface LettaModApi {
  capabilities?: {
    permissions?: boolean;
  };
  permissions?: {
    register(overlay: PermissionOverlay): () => void;
  };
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
    description: "AWS access key ID (AKIA*)",
    regex: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    type: "github-token",
    description: "GitHub token (ghp_*/gho_*/ghu_*/ghs_*/ghr_*)",
    regex: /\bgh[pousr]_[a-zA-Z0-9]{36}\b/,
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
    regex: /\bsk_live_[a-zA-Z0-9]{24}\b/,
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
    regex: /\bsk-proj-[a-zA-Z0-9_]{20,}\b/,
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
    regex: /^(?:API_?KEY|SECRET|TOKEN|PASSWORD|AWS_?ACCESS_?KEY)\s*=\s*[^"'\s]{8,}/i,
  },
];

// Generic credential assignment — catches password = "..." etc.
// Requires at least 8 chars in the value to avoid short false positives.
const credentialAssignmentPattern: Pattern = {
  type: "credential-assignment",
  description: "Hardcoded credential assignment",
  regex:
    /\b(?:password|passwd|pwd|secret|api_key|apikey|api-key|access_token|auth_token|private_key)\s*[:=]\s*["'][^"']{8,}["']/i,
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
    normalized.startsWith("test-") ||
    normalized.includes(".fixture.") ||
    normalized.includes(".mock.")
  );
}

const allPatterns = [...specificPatterns, credentialAssignmentPattern];

// Pre-compile global regexes once at module load (matchAll requires the g flag).
const compiledPatterns = allPatterns.map((p) => ({
  type: p.type,
  description: p.description,
  globalRegex: p.regex.global ? p.regex : new RegExp(p.regex.source, `${p.regex.flags}g`),
}));

export function scanForSecrets(content: string, filePath?: string): SecretFinding[] {
  if (!content) return [];

  // Skip test files — secrets in tests are usually fake/test values.
  if (filePath && isTestFile(filePath)) return [];

  const lines = content.split("\n");
  const findings: SecretFinding[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineFindings: SecretFinding[] = [];

    for (const pattern of compiledPatterns) {
      const matches = line.matchAll(pattern.globalRegex);

      for (const match of matches) {
        if (placeholderPattern.test(match[0])) continue;

        if (pattern.type === "credential-assignment") {
          // HTTP header allowlist — skip if line is a safe HTTP header.
          const headerKey = extractHeaderKey(line);
          if (headerKey && SAFE_HEADER_KEYS.has(headerKey)) continue;

          const valueMatch = match[0].match(/["']([^"']+)["']/);
          if (valueMatch) {
            if (placeholderPattern.test(valueMatch[1])) continue;
            if (looksLikeEnvVarName(valueMatch[1])) continue;
          }
        }

        if (pattern.type === "env-file-secret") {
          const valueMatch = match[0].match(/=\s*(\S+)/);
          if (valueMatch) {
            if (placeholderPattern.test(valueMatch[1])) continue;
            if (looksLikeEnvVarName(valueMatch[1])) continue;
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
  if (!letta.capabilities?.permissions) return;

  return letta.permissions.register({
    id: "secrets-scanning",
    description:
      "Blocks writes containing detected secrets (API keys, tokens, private keys, credential assignments).",
    check(event: ToolEvent) {
      if (event.toolName !== "Write" && event.toolName !== "Edit") return undefined;

      let content: string | undefined;

      if (event.toolName === "Write") {
        content = event.args?.content;
      } else if (event.toolName === "Edit") {
        content = event.args?.new_string;
      }

      if (typeof content !== "string") return undefined;

      const filePath = event.args?.file_path;
      const findings = scanForSecrets(content, filePath);
      if (findings.length === 0) return undefined;

      const location = filePath ? ` in ${filePath}` : "";
      const details = findings.map((f) => `L${f.line}: ${f.description}`).join(", ");

      return {
        decision: "deny" as const,
        reason: `Potential secrets${location}: ${details}. Remove or replace with environment variable references before writing.`,
      };
    },
  });
}
