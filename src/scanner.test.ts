import { describe, expect, it } from "vitest";
import { scanForSecrets } from "./mod.js";

describe("scanForSecrets", () => {
  // --- Specific pattern detection ---

  it("detects AWS access keys", () => {
    const content = `
const config = {
  accessKeyId: "AKIAIOSFODNN7EXAMPLE",
  region: "us-east-1",
};
`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("aws-access-key");
    expect(findings[0].line).toBe(3);
  });

  it("detects AWS temporary credentials (ASIA*)", () => {
    const content = `const token = "ASIAIOSFODNN7EXAMPLE"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("aws-access-key");
  });

  it("detects GitHub tokens", () => {
    const content = `const token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("github-token");
  });

  it("detects GitHub tokens longer than 36 chars", () => {
    const content = `const token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234567890";`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("github-token");
  });

  it("detects Google API keys", () => {
    const content = `const key = "AIzaSyDQVPLrS1Jm5o8Z3uXk2nQwRtYpLmNbVcX";`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("google-api-key");
  });

  it("detects Slack tokens", () => {
    const content = `const slack = "xoxb-1234567890-abcdefghij";`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("slack-token");
  });

  it("detects Stripe secret keys", () => {
    const content = `const stripe = "sk_live_1234567890abcdefghijklmn";`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("stripe-secret-key");
  });

  it("detects Stripe secret keys longer than 24 chars", () => {
    const content = `const stripe = "sk_live_1234567890abcdefghijklmnXYZ12345";`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("stripe-secret-key");
  });

  it("detects Hugging Face tokens", () => {
    const content = `const hf = "hf_abcdefghijklmnopqrstuvwxyz1234567890";`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("huggingface-token");
  });

  it("detects PEM private keys", () => {
    const content = `
const key = \`-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz
-----END RSA PRIVATE KEY-----\`;
`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("private-key");
  });

  it("detects generic credential assignments", () => {
    const content = `
const password = "supersecret123";
const api_key = "abcdef1234567890abcdef1234567890";
`;
    const findings = scanForSecrets(content);
    expect(findings.length).toBeGreaterThanOrEqual(2);
    expect(findings.some((f) => f.type === "credential-assignment")).toBe(true);
  });

  it("detects unquoted credential assignments", () => {
    const content = `const access_token = mysecret12345678`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("credential-assignment");
  });

  it("detects unquoted credential assignments with colon separator", () => {
    const content = `const auth_token: mysecret12345678`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("credential-assignment");
  });

  it("detects Authorization header with Bearer token", () => {
    const content = `const authorization = "Bearer-mysecret12345678"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("credential-assignment");
  });

  // --- Codex review findings ---

  it("does not flag credential-assignment with process.env references", () => {
    const content = `const access_token = process.env.ACCESS_TOKEN`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("does not flag credential-assignment with config references", () => {
    const content = `const api_key = config.OPENAI_API_KEY`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("detects Authorization: Bearer header (unquoted, space in value)", () => {
    const content = `Authorization: Bearer opaque-token-12345678`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("authorization-header");
  });

  it("detects Authorization: Basic header", () => {
    const content = `Authorization: Basic dXNlcjpwYXNzMTIzNDU2`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("authorization-header");
  });

  it("detects quoted Authorization header key in JSON", () => {
    const content = `"Authorization": "Bearer opaque-token-12345678"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("authorization-header");
  });

  it("detects quoted password key in JSON", () => {
    const content = `"password": "mysecret12345"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("credential-assignment");
  });

  it("does not flag Authorization header with process.env token", () => {
    const content = `Authorization: Bearer process.env.TOKEN`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("does not flag credential-assignment in // comments", () => {
    const content = `// password: "must be 8 chars"`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("does not flag credential-assignment in # comments", () => {
    const content = `# password = "must be 8 chars"`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("does not flag credential-assignment in JSDoc lines", () => {
    const content = ` * password: "must be 8 chars"`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("does not flag credential-assignment in SQL comments", () => {
    const content = `-- password: "must be 8 chars"`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("does not flag credential-assignment in indented comments", () => {
    const content = `  // password: "must be 8 chars"`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("still flags specific patterns in comments", () => {
    const content = `// const key = "AKIAIOSFODNN7EXAMPLE"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("aws-access-key");
  });

  it("still flags credential-assignment in non-comment lines", () => {
    const content = `const password = "mysecret12345"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("credential-assignment");
  });

  // --- Clean content ---

  it("returns empty for clean code", () => {
    const content = `
package main

import "fmt"

func main() {
    fmt.Println("hello world")
}
`;
    const findings = scanForSecrets(content);
    expect(findings).toEqual([]);
  });

  it("returns empty for code with non-secret string literals", () => {
    const content = `
const name = "Robert";
const greeting = "Hello, world!";
const port = 8080;
`;
    const findings = scanForSecrets(content);
    expect(findings).toEqual([]);
  });

  // --- Placeholder allowlist ---

  it("does not flag placeholder values", () => {
    const content = `
const apiKey = "YOUR_API_KEY";
const token = "YOUR_TOKEN_HERE";
const password = "EXAMPLE_PASSWORD";
`;
    const findings = scanForSecrets(content);
    expect(findings).toEqual([]);
  });

  // --- Multiple findings ---

  it("detects multiple secrets in the same content", () => {
    const content = `
const aws = "AKIAIOSFODNN7EXAMPLE";
const gh = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(2);
    expect(findings[0].type).toBe("aws-access-key");
    expect(findings[1].type).toBe("github-token");
  });

  // --- Line numbers ---

  it("reports correct line numbers", () => {
    const content = `line 1
line 2
line 3
const secret = "AKIAIOSFODNN7EXAMPLE";
line 5
`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(4);
  });

  // --- Edge cases ---

  it("returns empty for empty string", () => {
    expect(scanForSecrets("")).toEqual([]);
  });

  it("does not flag short variable values near credential keywords", () => {
    const content = `
const password = "abc";
const token = "xyz";
`;
    const findings = scanForSecrets(content);
    expect(findings).toEqual([]);
  });

  it("detects secrets in single-line content", () => {
    const content = `const key = "AKIAIOSFODNN7EXAMPLE"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(1);
  });

  it("includes human-readable description in findings", () => {
    const content = `const key = "AKIAIOSFODNN7EXAMPLE"`;
    const findings = scanForSecrets(content);
    expect(findings[0].description).toBe("AWS access key ID (AKIA*/ASIA*)");
  });

  // --- Test file scanning (no bypass via file path) ---
  it("scans test files — no bypass via file path", () => {
    const content = `const key = "AKIAIOSFODNN7EXAMPLE"`;
    expect(scanForSecrets(content)).toHaveLength(1);
  });

  it("scans non-test files", () => {
    const content = `const key = "AKIAIOSFODNN7EXAMPLE"`;
    expect(scanForSecrets(content)).toHaveLength(1);
  });

  // --- .env format detection ---
  it("detects .env format secrets", () => {
    const content = `API_KEY=sk-1234567890abcdefghijklmnop`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("env-file-secret");
  });

  it("does not flag .env format with placeholder values", () => {
    const content = `API_KEY=YOUR_API_KEY`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("does not flag .env format with env var name values", () => {
    const content = `API_KEY=FIREWORKS_API_KEY`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  it("detects .env format with quoted values", () => {
    const content = `TOKEN="mysecret12345678"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("env-file-secret");
  });

  it("detects .env format with single-quoted values", () => {
    const content = `SECRET='mysecret12345678'`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("env-file-secret");
  });

  // --- Env var name detection ---
  it("does not flag env var name references in credential assignments", () => {
    const content = `const api_key = "FIREWORKS_API_KEY"`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  // --- HTTP header allowlist ---
  it("does not flag credential-like values in safe HTTP header context", () => {
    const content = `"user-agent": "secret: 'my-secret-value'"`;
    expect(scanForSecrets(content)).toEqual([]);
  });

  // --- GitHub fine-grained PAT ---
  it("detects GitHub fine-grained PATs", () => {
    const content = `const token = "github_pat_${"a".repeat(82)}"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("github-fine-grained-pat");
  });

  // --- OpenAI project key with hyphens (base64url body) ---
  it("detects OpenAI project keys with hyphens", () => {
    const content = `const key = "sk-proj-Ab12Cd34-Ef56Gh78-Ij90Kl12Mn34Op56Qr78St90Uv"`;
    const findings = scanForSecrets(content);
    expect(findings).toHaveLength(1);
    expect(findings[0].type).toBe("openai-project-key");
  });
});
