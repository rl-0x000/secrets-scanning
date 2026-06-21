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

  it("detects GitHub tokens", () => {
    const content = `const token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";`;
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
    expect(findings[0].description).toBe("AWS access key ID (AKIA*)");
  });

  // --- Test file skipping ---
  it("skips test files", () => {
    const content = `const key = "AKIAIOSFODNN7EXAMPLE"`;
    expect(scanForSecrets(content, "src/scanner.test.ts")).toEqual([]);
  });

  it("does not skip non-test files", () => {
    const content = `const key = "AKIAIOSFODNN7EXAMPLE"`;
    expect(scanForSecrets(content, "src/config.ts")).toHaveLength(1);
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
});
