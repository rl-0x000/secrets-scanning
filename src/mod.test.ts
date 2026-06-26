import { afterEach, describe, expect, it, vi } from "vitest";
import activate, {
  type ChalkLike,
  type LettaModApi,
  type ModEventContext,
  type PanelConfig,
  type PanelContext,
  type PanelHandle,
  type PermissionOverlay,
  type ToolEndEvent,
  type ToolEndHandler,
  type ToolEndResult,
  type ToolEvent,
} from "./mod.js";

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

// Test double that also captures the panel registration (0.27.17+).
function createTestLettaWithPanel() {
  let registeredOverlay: PermissionOverlay | null = null;
  let registeredPanel: PanelConfig | null = null;
  let panelClosed = false;
  let panelUpdateCount = 0;

  const fakeChalk: ChalkLike = {
    yellow: (t: string) => t,
    red: (t: string) => t,
    bold: (t: string) => t,
    dim: (t: string) => t,
  };

  const panelCtx: PanelContext = { row: 0, columns: 80, chalk: fakeChalk };

  const letta: LettaModApi = {
    capabilities: { permissions: true, ui: { panels: true } },
    permissions: {
      register(overlay: PermissionOverlay) {
        registeredOverlay = overlay;
        return () => {
          registeredOverlay = null;
        };
      },
    },
    ui: {
      openPanel(panel: PanelConfig): PanelHandle {
        registeredPanel = panel;
        panelClosed = false;
        panelUpdateCount = 0;
        return {
          close() {
            panelClosed = true;
          },
          update() {
            panelUpdateCount++;
          },
        };
      },
    },
  };

  return {
    letta,
    getOverlay: () => registeredOverlay,
    getPanel: () => registeredPanel,
    isPanelClosed: () => panelClosed,
    getPanelUpdateCount: () => panelUpdateCount,
    getPanelCtx: () => panelCtx,
  };
}

// Test double that also captures the tool_end event handler (0.27.17+).
function createTestLettaWithEvents() {
  let registeredOverlay: PermissionOverlay | null = null;
  let registeredPanel: PanelConfig | null = null;
  let panelClosed = false;
  let panelUpdateCount = 0;
  let toolEndHandler: ToolEndHandler | null = null;
  let toolEndUnregistered = false;

  const fakeChalk: ChalkLike = {
    yellow: (t: string) => t,
    red: (t: string) => t,
    bold: (t: string) => t,
    dim: (t: string) => t,
  };

  const panelCtx: PanelContext = { row: 0, columns: 80, chalk: fakeChalk };

  const letta: LettaModApi = {
    capabilities: { permissions: true, events: { tools: true }, ui: { panels: true } },
    permissions: {
      register(overlay: PermissionOverlay) {
        registeredOverlay = overlay;
        return () => {
          registeredOverlay = null;
        };
      },
    },
    events: {
      on(name: string, handler: ToolEndHandler): () => void {
        if (name === "tool_end") {
          toolEndHandler = handler;
          toolEndUnregistered = false;
          return () => {
            toolEndUnregistered = true;
            toolEndHandler = null;
          };
        }
        return () => {};
      },
      off() {},
    },
    ui: {
      openPanel(panel: PanelConfig): PanelHandle {
        registeredPanel = panel;
        panelClosed = false;
        panelUpdateCount = 0;
        return {
          close() {
            panelClosed = true;
          },
          update() {
            panelUpdateCount++;
          },
        };
      },
    },
  };

  return {
    letta,
    getOverlay: () => registeredOverlay,
    getPanel: () => registeredPanel,
    isPanelClosed: () => panelClosed,
    getPanelUpdateCount: () => panelUpdateCount,
    getPanelCtx: () => panelCtx,
    getToolEndHandler: () => toolEndHandler,
    isToolEndUnregistered: () => toolEndUnregistered,
  };
}

let eventCounter = 0;

function makeEvent(
  toolName: string,
  args: Record<string, unknown>,
  overrides: Partial<ToolEvent> = {},
): ToolEvent {
  return {
    agentId: null,
    conversationId: "conversation-1",
    toolCallId: `tool-call-${eventCounter++}`,
    toolName,
    args,
    cwd: "/test",
    workingDirectory: "/test",
    permissionMode: null,
    phase: "execution" as const,
    ...overrides,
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

  it("denies MultiEdit when any edit's new_string contains a secret", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("MultiEdit", {
      file_path: "/src/config.ts",
      edits: [
        { old_string: "const a = 1", new_string: "const a = 2" },
        { old_string: "const key = old", new_string: `const key = "AKIAIOSFODNN7EXAMPLE"` },
      ],
    });

    const result = overlay.check(event);
    expect(result?.decision).toBe("deny");
    expect(result?.reason).toContain("AWS access key ID");
  });

  it("returns undefined for MultiEdit with clean edits", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("MultiEdit", {
      file_path: "/src/config.ts",
      edits: [
        { old_string: "const a = 1", new_string: "const a = 2" },
        { old_string: "const b = 3", new_string: "const b = 4" },
      ],
    });

    expect(overlay.check(event)).toBeUndefined();
  });

  it("always asks during approval for test files with secrets", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent(
      "Write",
      {
        file_path: "/src/scanner.test.ts",
        content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
      },
      { phase: "approval" },
    );

    const result = overlay.check(event);
    expect(result?.decision).toBe("alwaysAsk");
    expect(result?.reason).toContain("AWS access key ID");
  });

  it("always asks for test-* pattern with full path (regression: startsWith bug)", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent(
      "Write",
      {
        file_path: "/tmp/test-secrets.ts",
        content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
      },
      { phase: "approval" },
    );

    const result = overlay.check(event);
    expect(result?.decision).toBe("alwaysAsk");
    expect(result?.reason).toContain("AWS access key ID");
  });

  it("allows execution for the same approved test-file secret", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const args = {
      file_path: "/src/scanner.test.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    };
    const correlation = {
      agentId: "agent-1",
      conversationId: "conversation-1",
      toolCallId: "tool-call-approved-test-write",
    };

    const approval = overlay.check(makeEvent("Write", args, { ...correlation, phase: "approval" }));
    expect(approval?.decision).toBe("alwaysAsk");

    const execution = overlay.check(
      makeEvent("Write", args, { ...correlation, phase: "execution" }),
    );
    expect(execution).toEqual({
      decision: "allow",
      reason: "Approved test fixture secret from approval phase.",
    });
  });

  it("consumes a test-file approval after one execution", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const args = {
      file_path: "/src/scanner.test.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    };
    const correlation = {
      conversationId: "conversation-1",
      toolCallId: "tool-call-consumed-approval",
    };

    overlay.check(makeEvent("Write", args, { ...correlation, phase: "approval" }));
    expect(
      overlay.check(makeEvent("Write", args, { ...correlation, phase: "execution" }))?.decision,
    ).toBe("allow");

    const replay = overlay.check(makeEvent("Write", args, { ...correlation, phase: "execution" }));
    expect(replay?.decision).toBe("deny");
    expect(replay?.reason).toContain("not approved in the approval phase");
  });

  it("denies execution when test-file content differs from approved content", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const correlation = {
      conversationId: "conversation-1",
      toolCallId: "tool-call-modified-content",
    };

    overlay.check(
      makeEvent(
        "Write",
        {
          file_path: "/src/scanner.test.ts",
          content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
        },
        { ...correlation, phase: "approval" },
      ),
    );

    const execution = overlay.check(
      makeEvent(
        "Write",
        {
          file_path: "/src/scanner.test.ts",
          content: `const key = "ASIAIOSFODNN7EXAMPLE"`,
        },
        { ...correlation, phase: "execution" },
      ),
    );

    expect(execution?.decision).toBe("deny");
    expect(execution?.reason).toContain("not approved in the approval phase");
  });

  it("denies execution when the test-file tool call was not approved", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Write", {
      file_path: "/src/scanner.test.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    });

    const result = overlay.check(event);
    expect(result?.decision).toBe("deny");
    expect(result?.reason).toContain("not approved in the approval phase");
  });

  it("still denies for non-test files with secrets", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent("Write", {
      file_path: "/src/config.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    });

    const result = overlay.check(event);
    expect(result?.decision).toBe("deny");
  });

  it("always asks during approval for MultiEdit to test files with secrets", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const event = makeEvent(
      "MultiEdit",
      {
        file_path: "/src/scanner.test.ts",
        edits: [
          { old_string: "const a = 1", new_string: "const a = 2" },
          { old_string: "const key = old", new_string: `const key = "AKIAIOSFODNN7EXAMPLE"` },
        ],
      },
      { phase: "approval" },
    );

    const result = overlay.check(event);
    expect(result?.decision).toBe("alwaysAsk");
  });

  it("allows execution for the same approved MultiEdit to a test file", () => {
    const { letta, getOverlay } = createTestLetta();
    activate(letta);
    const overlay = getOverlay();

    const args = {
      file_path: "/src/scanner.test.ts",
      edits: [
        { old_string: "const a = 1", new_string: "const a = 2" },
        { old_string: "const key = old", new_string: `const key = "AKIAIOSFODNN7EXAMPLE"` },
      ],
    };
    const correlation = {
      conversationId: "conversation-1",
      toolCallId: "tool-call-approved-multiedit",
    };

    expect(
      overlay.check(makeEvent("MultiEdit", args, { ...correlation, phase: "approval" }))?.decision,
    ).toBe("alwaysAsk");
    expect(
      overlay.check(makeEvent("MultiEdit", args, { ...correlation, phase: "execution" }))?.decision,
    ).toBe("allow");
  });
});

describe("panel integration", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("registers a panel when ui.openPanel is available", () => {
    const { letta, getPanel } = createTestLettaWithPanel();
    activate(letta);
    expect(getPanel()).not.toBeNull();
    expect(getPanel()?.id).toBe("secrets-scanner");
    expect(getPanel()?.order).toBe(1);
  });

  it("does not register a panel when ui.openPanel is absent (backwards compat)", () => {
    const { letta } = createTestLetta();
    activate(letta);
    // No crash — mod works exactly as before without panel.
    expect(letta.ui).toBeUndefined();
  });

  it("panel render returns empty string when no secrets detected", () => {
    const { letta, getOverlay, getPanel, getPanelCtx } = createTestLettaWithPanel();
    activate(letta);
    const overlay = getOverlay();
    const panel = getPanel();
    if (!panel) throw new Error("panel not registered");

    // Clean write — no secrets, no warning.
    overlay.check(makeEvent("Write", { file_path: "/src/clean.ts", content: "const x = 1;" }));
    expect(panel.render(getPanelCtx())).toBe("");
  });

  it("panel does NOT show warning for denied non-test writes", () => {
    const { letta, getOverlay, getPanel, getPanelCtx } = createTestLettaWithPanel();
    activate(letta);
    const overlay = getOverlay();
    const panel = getPanel();
    if (!panel) throw new Error("panel not registered");

    const result = overlay.check(
      makeEvent("Write", {
        file_path: "/src/config.ts",
        content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
      }),
    );
    expect(result?.decision).toBe("deny");
    // Panel should NOT show a warning — the write was blocked.
    expect(panel.render(getPanelCtx())).toBe("");
  });

  it("panel does NOT show warning during approval phase for test files", () => {
    const { letta, getOverlay, getPanel, getPanelCtx } = createTestLettaWithPanel();
    activate(letta);
    const overlay = getOverlay();
    const panel = getPanel();
    if (!panel) throw new Error("panel not registered");

    const result = overlay.check(
      makeEvent(
        "Write",
        {
          file_path: "/src/scanner.test.ts",
          content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
        },
        { phase: "approval" },
      ),
    );
    expect(result?.decision).toBe("alwaysAsk");
    // Panel should NOT show a warning — write not yet approved.
    expect(panel.render(getPanelCtx())).toBe("");
  });

  it("panel shows warning only after approved test file write", () => {
    const { letta, getOverlay, getPanel, getPanelCtx } = createTestLettaWithPanel();
    activate(letta);
    const overlay = getOverlay();
    const panel = getPanel();
    if (!panel) throw new Error("panel not registered");

    const args = {
      file_path: "/src/scanner.test.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    };
    const correlation = {
      agentId: "agent-1",
      conversationId: "conversation-1",
      toolCallId: "tool-call-panel-approved-test",
    };

    // Approval phase — no panel warning.
    overlay.check(makeEvent("Write", args, { ...correlation, phase: "approval" }));
    expect(panel.render(getPanelCtx())).toBe("");

    // Execution phase — approved, panel warning shown.
    overlay.check(makeEvent("Write", args, { ...correlation, phase: "execution" }));
    const rendered = panel.render(getPanelCtx());
    expect(rendered).toContain("Secrets");
    expect(rendered).toContain("AWS access key ID");
    expect(rendered).toContain("/src/scanner.test.ts");
  });

  it("panel warning is cleared after TTL", () => {
    vi.useFakeTimers();
    const { letta, getOverlay, getPanel, getPanelCtx } = createTestLettaWithPanel();
    activate(letta);
    const overlay = getOverlay();
    const panel = getPanel();
    if (!panel) throw new Error("panel not registered");

    const args = {
      file_path: "/src/scanner.test.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    };
    const correlation = {
      agentId: "agent-1",
      conversationId: "conversation-1",
      toolCallId: "tool-call-panel-ttl",
    };

    overlay.check(makeEvent("Write", args, { ...correlation, phase: "approval" }));
    overlay.check(makeEvent("Write", args, { ...correlation, phase: "execution" }));
    expect(panel.render(getPanelCtx())).not.toBe("");

    vi.advanceTimersByTime(31_000);
    expect(panel.render(getPanelCtx())).toBe("");
  });

  it("panel warning is cleared on next check call", () => {
    const { letta, getOverlay, getPanel, getPanelCtx } = createTestLettaWithPanel();
    activate(letta);
    const overlay = getOverlay();
    const panel = getPanel();
    if (!panel) throw new Error("panel not registered");

    const args = {
      file_path: "/src/scanner.test.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    };
    const correlation = {
      agentId: "agent-1",
      conversationId: "conversation-1",
      toolCallId: "tool-call-panel-clear",
    };

    overlay.check(makeEvent("Write", args, { ...correlation, phase: "approval" }));
    overlay.check(makeEvent("Write", args, { ...correlation, phase: "execution" }));
    expect(panel.render(getPanelCtx())).not.toBe("");

    // Next tool call (clean write) clears the warning.
    overlay.check(makeEvent("Write", { file_path: "/src/clean.ts", content: "const x = 1;" }));
    expect(panel.render(getPanelCtx())).toBe("");
  });

  it("cleanup closes the panel", () => {
    const { letta, isPanelClosed } = createTestLettaWithPanel();
    const disposer = activate(letta);
    expect(isPanelClosed()).toBe(false);
    disposer?.();
    expect(isPanelClosed()).toBe(true);
  });

  it("panel triggers update when warning is set on approved write", () => {
    const { letta, getOverlay, getPanelUpdateCount } = createTestLettaWithPanel();
    activate(letta);
    const overlay = getOverlay();

    const args = {
      file_path: "/src/scanner.test.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    };
    const correlation = {
      agentId: "agent-1",
      conversationId: "conversation-1",
      toolCallId: "tool-call-panel-update",
    };

    overlay.check(makeEvent("Write", args, { ...correlation, phase: "approval" }));
    const before = getPanelUpdateCount();
    overlay.check(makeEvent("Write", args, { ...correlation, phase: "execution" }));
    expect(getPanelUpdateCount()).toBeGreaterThan(before);
  });
});

describe("tool_end event handler", () => {
  const fakeEventContext: ModEventContext = {};

  function makeToolEndEvent(
    toolName: string,
    status: "success" | "error",
    output: string,
  ): ToolEndEvent {
    return {
      agentId: null,
      conversationId: "conversation-1",
      toolCallId: `tool-end-${eventCounter++}`,
      toolName,
      status,
      output,
    };
  }

  it("registers a tool_end handler when events.tools capability is available", () => {
    const { letta, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    expect(getToolEndHandler()).not.toBeNull();
  });

  it("does not register a tool_end handler when events capability is absent", () => {
    const { letta } = createTestLetta();
    activate(letta);
    // No crash — mod works without events.
  });

  it("denial reason includes remediation advice for denied writes", () => {
    const { letta, getOverlay, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    const overlay = getOverlay();
    const handler = getToolEndHandler();
    if (!handler) throw new Error("tool_end handler not registered");

    // Trigger a denial by checking a write with secrets.
    const checkResult = overlay.check(
      makeEvent("Write", {
        file_path: "/src/config.ts",
        content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
      }),
    );
    expect(checkResult?.decision).toBe("deny");
    // The denial reason now includes remediation advice directly.
    expect(checkResult?.reason).toContain("Suggested fix:");
    expect(checkResult?.reason).toContain("AWS_ACCESS_KEY_ID");
    expect(checkResult?.reason).toContain("~/.aws/credentials");

    // The tool_end handler should NOT double-append since the reason
    // already contains "Suggested fix:".
    const event = makeToolEndEvent("Write", "error", checkResult?.reason ?? "");
    const result = handler(event, fakeEventContext);
    expect(result).toBeUndefined();
  });

  it("denial reason includes remediation advice for GitHub token", () => {
    const { letta, getOverlay, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    const overlay = getOverlay();
    const handler = getToolEndHandler();
    if (!handler) throw new Error("tool_end handler not registered");

    const checkResult = overlay.check(
      makeEvent("Write", {
        file_path: "/src/config.ts",
        content: `const token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"`,
      }),
    );
    expect(checkResult?.decision).toBe("deny");
    expect(checkResult?.reason).toContain("Suggested fix:");
    expect(checkResult?.reason).toContain("GITHUB_TOKEN");

    // The tool_end handler should NOT double-append.
    const event = makeToolEndEvent("Write", "error", checkResult?.reason ?? "");
    const result = handler(event, fakeEventContext);
    expect(result).toBeUndefined();
  });

  it("appends remediation advice when output lacks it (edge case)", () => {
    const { letta, getOverlay, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    const overlay = getOverlay();
    const handler = getToolEndHandler();
    if (!handler) throw new Error("tool_end handler not registered");

    // Trigger a denial (sets lastScanFindings).
    overlay.check(
      makeEvent("Write", {
        file_path: "/src/config.ts",
        content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
      }),
    );

    // Simulate a tool_end event with an error that mentions "Potential secrets"
    // but does NOT already contain "Suggested fix:" (e.g., execution-phase denial).
    const event = makeToolEndEvent(
      "Write",
      "error",
      "Error: Tool execution denied by secrets-scanning. Potential secrets in /src/config.ts: L1: AWS access key ID.",
    );
    const result = handler(event, fakeEventContext) as ToolEndResult | undefined;

    expect(result).toBeDefined();
    expect(result?.result.status).toBe("error");
    expect(result?.result.output).toContain("Suggested fix:");
    expect(result?.result.output).toContain("AWS_ACCESS_KEY_ID");
  });

  it("appends warning to approved test file write with secrets", () => {
    const { letta, getOverlay, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    const overlay = getOverlay();
    const handler = getToolEndHandler();
    if (!handler) throw new Error("tool_end handler not registered");

    const args = {
      file_path: "/src/scanner.test.ts",
      content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
    };
    const correlation = {
      agentId: "agent-1",
      conversationId: "conversation-1",
      toolCallId: "tool-call-test-approval-end",
    };

    // Approval phase
    overlay.check(makeEvent("Write", args, { ...correlation, phase: "approval" }));
    // Execution phase — approved
    overlay.check(makeEvent("Write", args, { ...correlation, phase: "execution" }));

    // Simulate successful tool_end after approved write.
    const event = makeToolEndEvent("Write", "success", "File written successfully.");
    const result = handler(event, fakeEventContext) as ToolEndResult | undefined;

    expect(result).toBeDefined();
    expect(result?.result.status).toBe("success");
    expect(result?.result.output).toContain("Warning:");
    expect(result?.result.output).toContain("hardcoded secrets");
    expect(result?.result.output).toContain("/src/scanner.test.ts");
    expect(result?.result.output).toContain(".gitignore");
  });

  it("returns undefined for non-write tools", () => {
    const { letta, getOverlay, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    const overlay = getOverlay();
    const handler = getToolEndHandler();
    if (!handler) throw new Error("tool_end handler not registered");

    // Check a non-write tool (should not set lastScanFindings).
    overlay.check(makeEvent("Bash", { command: "ls" }));

    const event = makeToolEndEvent("Bash", "success", "file1.txt\nfile2.txt");
    const result = handler(event, fakeEventContext);
    expect(result).toBeUndefined();
  });

  it("returns undefined for clean writes", () => {
    const { letta, getOverlay, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    const overlay = getOverlay();
    const handler = getToolEndHandler();
    if (!handler) throw new Error("tool_end handler not registered");

    overlay.check(makeEvent("Write", { file_path: "/src/clean.ts", content: "const x = 1;" }));

    const event = makeToolEndEvent("Write", "success", "File written successfully.");
    const result = handler(event, fakeEventContext);
    expect(result).toBeUndefined();
  });

  it("returns undefined for error output without 'Potential secrets'", () => {
    const { letta, getOverlay, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    const overlay = getOverlay();
    const handler = getToolEndHandler();
    if (!handler) throw new Error("tool_end handler not registered");

    // Trigger a denial (sets lastScanFindings).
    overlay.check(
      makeEvent("Write", {
        file_path: "/src/config.ts",
        content: `const key = "AKIAIOSFODNN7EXAMPLE"`,
      }),
    );

    // But the tool_end event has a different error message.
    const event = makeToolEndEvent("Write", "error", "Permission denied by user");
    const result = handler(event, fakeEventContext);
    expect(result).toBeUndefined();
  });

  it("cleanup unregisters the tool_end handler", () => {
    const { letta, isToolEndUnregistered } = createTestLettaWithEvents();
    const disposer = activate(letta);
    expect(isToolEndUnregistered()).toBe(false);
    disposer?.();
    expect(isToolEndUnregistered()).toBe(true);
  });

  it("handles multiple secret types in denial reason", () => {
    const { letta, getOverlay, getToolEndHandler } = createTestLettaWithEvents();
    activate(letta);
    const overlay = getOverlay();
    const handler = getToolEndHandler();
    if (!handler) throw new Error("tool_end handler not registered");

    const checkResult = overlay.check(
      makeEvent("Write", {
        file_path: "/src/config.ts",
        content: `const key = "AKIAIOSFODNN7EXAMPLE"\nconst token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"`,
      }),
    );
    expect(checkResult?.decision).toBe("deny");
    // Both secret types should have remediation advice in the denial reason.
    expect(checkResult?.reason).toContain("Suggested fix:");
    expect(checkResult?.reason).toContain("AWS_ACCESS_KEY_ID");
    expect(checkResult?.reason).toContain("GITHUB_TOKEN");

    // The tool_end handler should NOT double-append.
    const event = makeToolEndEvent("Write", "error", checkResult?.reason ?? "");
    const result = handler(event, fakeEventContext);
    expect(result).toBeUndefined();
  });
});
