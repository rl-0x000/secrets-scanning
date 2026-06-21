import fc from "fast-check";
import { describe, it } from "vitest";
import { scanForSecrets } from "./mod.js";

// --- Generators ---

const UPPER_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".split("");
const ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".split("");
const GOOGLE_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_".split("");
const HEX = "0123456789abcdef".split("");

function chars(set: string[], min: number, max: number) {
  return fc
    .array(fc.constantFrom(...set), { minLength: min, maxLength: max })
    .map((a) => a.join(""));
}

const awsKeyGen = chars(UPPER_ALNUM, 16, 16).map((s) => `AKIA${s}`);
const githubTokenGen = chars(ALNUM, 36, 36).map((s) => `ghp_${s}`);
const googleApiKeyGen = chars(GOOGLE_CHARS, 35, 35).map((s) => `AIza${s}`);
const slackTokenGen = chars(ALNUM, 10, 20).map((s) => `xoxb-${s}`);
const stripeKeyGen = chars(ALNUM, 24, 24).map((s) => `sk_live_${s}`);
const hfTokenGen = chars(ALNUM, 30, 40).map((s) => `hf_${s}`);
const pemKeyGen = fc.constant("-----BEGIN RSA PRIVATE KEY-----");
const credentialAssignGen = chars(ALNUM, 8, 20).map((s) => `password = "${s}"`);
const lettaAccessGen = chars(HEX, 64, 64).map((s) => `at-let-${s}`);
const lettaRefreshGen = chars(HEX, 64, 64).map((s) => `rt-let-${s}`);
const openaiKeyGen = chars(ALNUM, 48, 48).map((s) => `sk-${s}`);
const openaiProjKeyGen = chars(ALNUM, 20, 40).map((s) => `sk-proj-${s}`);
const anthropicKeyGen = chars(GOOGLE_CHARS, 50, 80).map((s) => `sk-ant-${s}`);
const gitlabTokenGen = chars(GOOGLE_CHARS, 20, 20).map((s) => `glpat-${s}`);
const jwtGen = fc
  .tuple(chars(GOOGLE_CHARS, 10, 30), chars(GOOGLE_CHARS, 10, 30), chars(GOOGLE_CHARS, 10, 30))
  .map(([h, p, s]) => `eyJ${h}.eyJ${p}.${s}`);
const connectionStringGen = fc
  .tuple(
    fc.constantFrom("postgres", "mongodb", "redis", "mysql"),
    chars(ALNUM, 3, 10),
    chars(ALNUM, 8, 20),
    fc.constantFrom("localhost", "db.example.com", "10.0.0.1"),
  )
  .map(([proto, user, pass, host]) => `${proto}://${user}:${pass}@${host}:5432/db`);
const netlifyTokenGen = chars(ALNUM, 20, 40).map((s) => `nfp_${s}`);
const PAT_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_".split("");
const githubPatGen = chars(PAT_CHARS, 82, 82).map((s) => `github_pat_${s}`);

const secretGens: Array<{ type: string; gen: fc.Arbitrary<string> }> = [
  { type: "aws-access-key", gen: awsKeyGen },
  { type: "github-token", gen: githubTokenGen },
  { type: "google-api-key", gen: googleApiKeyGen },
  { type: "slack-token", gen: slackTokenGen },
  { type: "stripe-secret-key", gen: stripeKeyGen },
  { type: "huggingface-token", gen: hfTokenGen },
  { type: "private-key", gen: pemKeyGen },
  { type: "credential-assignment", gen: credentialAssignGen },
  { type: "letta-access-token", gen: lettaAccessGen },
  { type: "letta-refresh-token", gen: lettaRefreshGen },
  { type: "openai-api-key", gen: openaiKeyGen },
  { type: "openai-project-key", gen: openaiProjKeyGen },
  { type: "anthropic-api-key", gen: anthropicKeyGen },
  { type: "gitlab-token", gen: gitlabTokenGen },
  { type: "jwt", gen: jwtGen },
  { type: "connection-string", gen: connectionStringGen },
  { type: "netlify-token", gen: netlifyTokenGen },
  { type: "github-fine-grained-pat", gen: githubPatGen },
];

// Safe lines that don't match any secret pattern.
const safeLineGen = fc.constantFrom(
  'const x = "hello";',
  'var name = "world";',
  "let value = 42;",
  "return result;",
  "// comment",
  "",
  'fmt.Println("hello")',
  "if err != nil {",
  "    return err",
  "}",
  "package main",
  'import "fmt"',
  "func main() {}",
);

const placeholderGen = fc.constantFrom(
  "YOUR_API_KEY",
  "YOUR_TOKEN_HERE",
  "EXAMPLE_PASSWORD",
  "PLACEHOLDER",
  "CHANGEME",
  "xxx",
  "REPLACE_ME",
);

// --- Properties ---

describe("scanForSecrets — property-based", () => {
  // Invariant: line numbers are always within [1, lineCount]
  it("line numbers are always valid", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 500 }), (content) => {
        const findings = scanForSecrets(content);
        const lineCount = content.split("\n").length;
        return findings.every((f) => f.line >= 1 && f.line <= lineCount);
      }),
    );
  });

  // Invariant: findings are ordered by line number (non-decreasing)
  it("findings are ordered by line number", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 500 }), (content) => {
        const findings = scanForSecrets(content);
        return findings.every((f, i) => i === 0 || f.line >= findings[i - 1].line);
      }),
    );
  });

  // Round-trip: generated secrets injected into clean content are always detected
  for (const { type, gen } of secretGens) {
    it(`detects generated ${type} (standalone)`, () => {
      fc.assert(
        fc.property(
          gen,
          fc.array(safeLineGen, { minLength: 0, maxLength: 10 }),
          fc.nat({ max: 10 }),
          (secret, lines, pos) => {
            const insertAt = pos % (lines.length + 1);
            const content = [...lines.slice(0, insertAt), secret, ...lines.slice(insertAt)].join(
              "\n",
            );
            const findings = scanForSecrets(content);
            return findings.some((f) => f.type === type);
          },
        ),
      );
    });

    it(`detects generated ${type} (embedded in code)`, () => {
      fc.assert(
        fc.property(
          gen,
          fc.array(safeLineGen, { minLength: 0, maxLength: 10 }),
          fc.nat({ max: 10 }),
          (secret, lines, pos) => {
            const line = `const x = "${secret}";`;
            const insertAt = pos % (lines.length + 1);
            const content = [...lines.slice(0, insertAt), line, ...lines.slice(insertAt)].join(
              "\n",
            );
            const findings = scanForSecrets(content);
            return findings.some((f) => f.type === type);
          },
        ),
      );
    });
  }

  // Transformation: replacing a secret value with a placeholder suppresses detection
  it("does not flag placeholder values in credential assignments", () => {
    fc.assert(
      fc.property(placeholderGen, (placeholder) => {
        const content = `const password = "${placeholder}";`;
        return scanForSecrets(content).length === 0;
      }),
    );
  });

  // No false positives: generated clean content produces no findings
  it("does not flag clean content", () => {
    fc.assert(
      fc.property(fc.array(safeLineGen, { minLength: 0, maxLength: 20 }), (lines) => {
        const content = lines.join("\n");
        return scanForSecrets(content).length === 0;
      }),
    );
  });

  // Dedup: when a specific pattern and credential-assignment match the same line,
  // only the specific pattern is reported
  it("suppresses credential-assignment when a specific pattern matches on the same line", () => {
    fc.assert(
      fc.property(awsKeyGen, (awsKey) => {
        const content = `const secret = "${awsKey}";`;
        const findings = scanForSecrets(content);
        return (
          findings.some((f) => f.type === "aws-access-key") &&
          !findings.some((f) => f.type === "credential-assignment")
        );
      }),
    );
  });

  // Line number correctness: injected secret at a known line has the correct line number
  it("reports correct line number for injected secret", () => {
    fc.assert(
      fc.property(
        awsKeyGen,
        fc.array(safeLineGen, { minLength: 1, maxLength: 10 }),
        fc.nat({ max: 9 }),
        (awsKey, lines, pos) => {
          const insertAt = pos % lines.length;
          const content = [...lines.slice(0, insertAt), awsKey, ...lines.slice(insertAt)].join(
            "\n",
          );
          const findings = scanForSecrets(content);
          const awsFinding = findings.find((f) => f.type === "aws-access-key");
          // Line is 1-indexed, insertAt is 0-indexed
          return awsFinding !== undefined && awsFinding.line === insertAt + 1;
        },
      ),
    );
  });

  // Test file skipping: any content with secrets is skipped for test file paths
  it("skips test files regardless of content", () => {
    const testPathGen = fc.constantFrom(
      "src/file.test.ts",
      "src/file.spec.ts",
      "__tests__/file.ts",
      "test/file.ts",
      "tests/file.ts",
      "test-utils/helpers.ts",
      "test-config.ts",
      "src/data.fixture.ts",
      "src/api.mock.ts",
    );
    fc.assert(
      fc.property(awsKeyGen, testPathGen, (secret, filePath) => {
        const content = `const x = "${secret}"`;
        return scanForSecrets(content, filePath).length === 0;
      }),
    );
  });

  // .env format: generated KEY=VALUE secrets are detected
  it("detects .env format secrets", () => {
    const envFormatGen = fc
      .tuple(
        fc.constantFrom("API_KEY", "SECRET", "TOKEN", "PASSWORD", "AWS_ACCESS_KEY"),
        chars(ALNUM, 8, 20),
      )
      .map(([key, value]) => `${key}=${value}`);
    fc.assert(
      fc.property(envFormatGen, (line) => {
        return scanForSecrets(line).some((f) => f.type === "env-file-secret");
      }),
    );
  });

  // Env var name: credential assignments with env var name values are not flagged
  it("does not flag env var name references in credential assignments", () => {
    const envVarNameGen = fc
      .tuple(
        fc.constantFrom("FIREWORKS", "OPENAI", "ANTHROPIC", "AWS", "STRIPE", "GITHUB"),
        fc.constantFrom("API_KEY", "SECRET", "TOKEN", "ACCESS_KEY", "SECRET_KEY"),
      )
      .map(([prefix, suffix]) => `${prefix}_${suffix}`);
    fc.assert(
      fc.property(envVarNameGen, (envVarName) => {
        const content = `const api_key = "${envVarName}"`;
        return scanForSecrets(content).length === 0;
      }),
    );
  });

  // HTTP header allowlist: credential-like values in safe HTTP header context are not flagged
  it("does not flag credential-like values in safe HTTP header context", () => {
    const headerGen = fc
      .tuple(
        fc.constantFrom("user-agent", "accept", "content-type", "origin", "referer", "host"),
        chars(ALNUM, 8, 20),
      )
      .map(([header, value]) => `"${header}": "secret: '${value}'"`);
    fc.assert(
      fc.property(headerGen, (line) => {
        return scanForSecrets(line).length === 0;
      }),
    );
  });
});
