import { describe, expect, it } from "vitest";
import activate, { type LettaModApi, type PermissionOverlay } from "./mod.js";

// Test double for the letta object — captures the registered permission overlay.
function createTestLetta() {
  let registeredOverlay: PermissionOverlay | null = null;

  const letta: LettaModApi = {
    capabilities: { permissions: true },
    permissions: {
      register(overlay: PermissionOverlay) {
        registeredOverlay = overlay;
        return () => {
          registeredOverlay = null;
        };
      },
    },
  };

  return {
    letta,
    getOverlay: () => registeredOverlay,
  };
}

function makeEvent(toolName: string, args: Record<string, unknown>) {
  return {
    agentId: null,
    conversationId: null,
    toolCallId: null,
    toolName,
    args,
    cwd: "/test",
    workingDirectory: "/test",
    permissionMode: null,
    phase: "execution" as const,
  };
}

describe("secrets-scanning mod", () => {
  it("registers a permission overlay when capabilities.permissions is available", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    expect(getOverlay()).not.toBeNull();
    expect(getOverlay().id).toBe("secrets-scanning");
  });

  it("returns undefined when capabilities.permissions is not available", () => {
    const letta: LettaModApi = { capabilities: {}, permissions: {} };
    const result = activate(letta);
    expect(result).toBeUndefined();
  });

  it("denies Write when content contains a secret", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Write", {
      file_path: "/src/config.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    });

    const result = overlay.check(event);
    expect(result).toEqual({
      decision: "deny",
      reason: expect.stringContaining("AWS access key ID"),
    });
  });

  it("denies Edit when new_string contains a secret", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Edit", {
      file_path: "/src/config.ts",
      old_string: "const key = old_value",
      new_string: `const key = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"`,
    });

    const result = overlay.check(event);
    expect(result).toEqual({
      decision: "deny",
      reason: expect.stringContaining("GitHub token"),
    });
  });

  it("returns undefined for clean Write content", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Write", {
      file_path: "/test/main.go",
      content: `package main\n\nfunc main() {\n  fmt.Println("hello")\n}`,
    });

    const result = overlay.check(event);
    expect(result).toBeUndefined();
  });

  it("returns undefined for clean Edit content", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Edit", {
      file_path: "/test/main.go",
      old_string: "fmt.Println",
      new_string: "fmt.Printf",
    });

    const result = overlay.check(event);
    expect(result).toBeUndefined();
  });

  it("returns undefined for non-write tools (Bash, Read)", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    for (const toolName of ["Bash", "Read", "Glob", "Grep"]) {
      const event = makeEvent(toolName, { command: "ls", file_path: "/test" });
      expect(overlay.check(event)).toBeUndefined();
    }
  });

  it("returns undefined when content is missing from args", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Write", { file_path: "/test/file.txt" });
    expect(overlay.check(event)).toBeUndefined();
  });

  it("returns undefined when content is not a string", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Write", {
      file_path: "/test/file.txt",
      content: 123,
    });
    expect(overlay.check(event)).toBeUndefined();
  });

  it("deny reason includes line numbers", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Write", {
      file_path: "/src/config.ts",
      content: `line 1\nconst key = "AKIAIOSFODNN7EXAMPLE"`,
    });

    const result = overlay.check(event);
    expect(result?.decision).toBe("deny");
    expect(result?.reason).toContain("L2");
  });

  it("does not scan old_string in Edit", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Edit", {
      file_path: "/src/config.ts",
      old_string: `const key = "AKIAIOSFODNN7EXAMPLE"`,
      new_string: `const key = process.env.API_KEY`,
    });

    const result = overlay.check(event);
    expect(result).toBeUndefined();
  });

  it("includes file path in deny reason", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Write", {
      file_path: "/src/config.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    });

    const result = overlay.check(event);
    expect(result?.reason).toContain("/src/config.ts");
  });

  it("returns a disposer function", () => {
    const { letta, getOverlay } = createTestLetta();
    const disposer = activate(letta);
    expect(typeof disposer).toBe("function");
    expect(getOverlay()).not.toBeNull();
    disposer?.();
    expect(getOverlay()).toBeNull();
  });
});
