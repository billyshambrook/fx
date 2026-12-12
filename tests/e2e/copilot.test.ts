import { expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runFx } from "../evals/eval-helpers";
import * as chat from "./fixtures/chat-completions";
import * as responses from "./fixtures/responses";
import * as messages from "./fixtures/anthropic-messages";

const token = "fixture-copilot-token";
const session = "fixture-session-token";
const timeoutMs = 20000;

function model(id: string, endpoint: string) {
  return {
    id, supported_endpoints: [endpoint], model_picker_enabled: true,
    capabilities: { type: "chat", supports: { tool_calls: true, streaming: true }, limits: { max_context_window_tokens: 128000, max_output_tokens: 8192 } },
  };
}

function fixture(models: object[], routes: Record<string, (body: any) => Response>) {
  const f = chat.createConfiguredProviderFixture(undefined, {
    "/models": () => Response.json({ data: models }),
    ...routes,
  });
  const options = {
    cwd: f.workspace, timeoutMs,
    env: { ...f.env, FX_TEST_COPILOT_URL: new URL(f.settings.providers.local.base_url).origin, COPILOT_GITHUB_TOKEN: token },
  };
  return { ...f, options };
}

test("Copilot selects Fusion Auto even on an Auto-only plan and sends the routed model and session token together", async () => {
  const selected = { ...model("hidden-future-id", "/responses"), model_picker_enabled: false };
  const f = fixture([selected], {
    "/auto": () => Response.json({ selected_model: selected, session_token: session }),
    "/responses": body => responses.completion(body.model, "routed reply"),
  });
  try {
    const activate = await runFx(["provider", "copilot"], f.options);
    expect(activate.stderr).toBe("");
    expect(activate.code).toBe(0);
    const saved = readFileSync(f.settingsPath, "utf8");
    expect(JSON.parse(saved).models.copilot).toBe("auto");
    expect(saved).not.toContain(token);
    const result = await runFx(["ask", "--no-save", "pick for me"], f.options);
    expect(result.stderr).toBe("");
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("routed reply");
    expect(f.requests.filter(r => r.method === "POST").map(r => r.path)).toEqual(["/auto", "/responses"]);
    const pick = f.requests.at(-2)!;
    expect(pick.body.prompt).toContain("pick for me");
    expect(pick.headers["copilot-session-token"]).toBeUndefined();
    const call = f.requests.at(-1)!;
    expect(call.body.model).toBe(selected.id);
    expect(call.body.input).toBeArray();
    expect(call.headers["copilot-session-token"]).toBe(session);
    expect(call.headers["x-initiator"]).toBe("user");
    for (const r of f.requests) expect(r.authorization).toBe("Bearer " + token);
  } finally { f.close(); }
}, timeoutMs);

test("Copilot lists new account models and uses the endpoint each advertises", async () => {
  const models = [model("future-a", "/v1/messages"), model("future-b", "/chat/completions"), model("future-c", "/responses")];
  const f = fixture([...models, { ...models[0], id: "blocked", policy: { state: "disabled" } }], {
    "/v1/messages": body => messages.completion(body.model),
    "/chat/completions": body => chat.completion(body.model),
    "/responses": body => responses.completion(body.model),
  });
  try {
    const list = await runFx(["models", "--json"], { ...f.options, env: { ...f.options.env, FX_PROVIDER: "copilot" } });
    expect(list.stderr).toBe("");
    expect(JSON.parse(list.stdout).ids).toEqual(["auto", "future-a", "future-b", "future-c"]);
    for (const m of models) {
      const result = await runFx(["ask", "--provider", "copilot", "--model", m.id, "--no-save", "hello"], f.options);
      expect(result.stderr).toBe("");
      expect(result.code).toBe(0);
      expect(result.stdout).toContain("local reply");
      const call = f.requests.at(-1)!;
      expect(call.path).toBe(m.supported_endpoints[0]);
      expect(call.headers["copilot-session-token"]).toBeUndefined();
      expect(call.body.model).toBe(m.id);
    }
  } finally { f.close(); }
}, timeoutMs);

test("Copilot sends tool results as an agent continuation", async () => {
  let calls = 0;
  const f = fixture([model("direct", "/chat/completions")], {
    "/chat/completions": body => ++calls === 1
      ? chat.toolCompletion(body.model, "read_file", { path: "note.txt" })
      : chat.completion(body.model, "tool reply"),
  });
  try {
    writeFileSync(join(f.workspace, "note.txt"), "fixture tool result");
    const result = await runFx(["ask", "--provider", "copilot", "--model", "direct", "--no-save", "read note.txt"], f.options);
    expect(result.stderr.trim()).toBe("Reading note.txt");
    expect(result.stdout).toContain("tool reply");
    const requests = f.requests.filter(r => r.method === "POST");
    expect(requests.map(r => r.headers["x-initiator"])).toEqual(["user", "agent"]);
    expect(JSON.stringify(requests[1].body.messages.at(-1))).toContain("fixture tool result");
  } finally { f.close(); }
}, timeoutMs);

test("Copilot rejects an invalid Auto session before sending inference and never prints credentials", async () => {
  const f = fixture([], {
    "/auto": () => Response.json({ selected_model: model("picked", "/responses"), session_token: session + "\r\nx-test: injected" }),
  });
  try {
    const result = await runFx(["ask", "--provider", "copilot", "--no-save", "hello"], f.options);
    expect(result.code).not.toBe(0);
    expect(f.requests.map(r => r.path)).toContain("/auto");
    expect(f.requests.map(r => r.path)).not.toContain("/responses");
    expect(result.stdout + result.stderr).not.toContain(session);
    expect(result.stdout + result.stderr).not.toContain(token);
  } finally { f.close(); }
}, timeoutMs);

test("Copilot uses its own profile token, prefers its environment variable and ignores general GitHub credentials", async () => {
  const f = fixture([], {});
  try {
    const saved = "fixture-profile-secret";
    writeFileSync(join(f.home, ".fx", "copilot-token"), saved, { mode: 0o600 });
    const options = { ...f.options, env: { ...f.options.env, FX_PROVIDER: "copilot" } };
    const profile = { ...options, env: { ...options.env, COPILOT_GITHUB_TOKEN: undefined, GH_TOKEN: "unrelated-token", GITHUB_TOKEN: "unrelated-token" } };
    const status = await runFx(["status", "--json"], profile);
    expect(JSON.parse(status.stdout).connected_providers).toContain("copilot");
    expect(status.stdout).not.toContain(saved);
    expect((await runFx(["models"], options)).code).toBe(0);
    expect(f.requests.at(-1)!.authorization).toBe("Bearer " + token);
    expect((await runFx(["models"], profile)).code).toBe(0);
    expect(f.requests.at(-1)!.authorization).toBe("Bearer " + saved);
    expect((await runFx(["logout", "copilot"], profile)).code).toBe(0);
    const count = f.requests.length;
    const refused = await runFx(["ask", "--no-save", "hello"], profile);
    expect(refused.code).not.toBe(0);
    expect(refused.stderr).toContain("fx login copilot");
    expect(f.requests.length).toBe(count);
  } finally { f.close(); }
}, timeoutMs);

test("Copilot masks both bearer and Auto session tokens in upstream errors", async () => {
  const f = fixture([], {
    "/auto": () => Response.json({ selected_model: model("picked", "/responses"), session_token: session }),
    "/responses": () => Response.json({ error: { message: "invalid input " + token + " " + session } }, { status: 400 }),
  });
  try {
    const result = await runFx(["ask", "--provider", "copilot", "--no-save", "hello"], f.options);
    expect(result.code).not.toBe(0);
    expect(f.requests.at(-1)!.path).toBe("/responses");
    expect(result.stderr + result.stdout).not.toContain(session);
    expect(result.stderr + result.stdout).not.toContain(token);
  } finally { f.close(); }
}, timeoutMs);

test("Copilot maps the chosen effort to the selected model's API", async () => {
  const direct = model("thinking", "/v1/messages");
  const reasoner = {
    ...direct, capabilities: {
      ...direct.capabilities,
      supports: { ...direct.capabilities.supports, adaptive_thinking: true, reasoning_effort: ["low", "high"] },
    },
  };
  const f = fixture([reasoner], {
    "/v1/messages": body => messages.completion(body.model),
  });
  try {
    const result = await runFx(["ask", "--provider", "copilot", "--model", direct.id, "--effort", "high", "--no-save", "hello"], f.options);
    expect(result.stderr).toBe("");
    expect(result.code).toBe(0);
    const call = f.requests.at(-1)!;
    expect(call.body.thinking).toEqual({ type: "adaptive" });
    expect(call.body.output_config).toEqual({ effort: "high" });
  } finally { f.close(); }
}, timeoutMs);

test("Copilot looks up the protocol for an Auto reply that contains only the model id", async () => {
  const selected = { ...model("opaque-id", "/v1/messages"), model_picker_enabled: false, auto: true };
  const f = fixture([selected], {
    "/auto": () => Response.json({ selected_model: { id: selected.id }, session_token: session }),
    "/v1/messages": body => messages.completion(body.model),
  });
  try {
    const result = await runFx(["ask", "--provider", "copilot", "--model", "auto", "--no-save", "hello"], f.options);
    expect(result.stderr).toBe("");
    expect(result.code).toBe(0);
    const call = f.requests.at(-1)!;
    expect(call.path).toBe("/v1/messages");
    expect(call.body.model).toBe(selected.id);
    expect(call.headers["copilot-session-token"]).toBe(session);
    expect(call.headers["x-interaction-type"]).toBe("conversation-agent");
  } finally { f.close(); }
}, timeoutMs);

test("Copilot routes automatic permission review and the following agent step through Fusion Auto", async () => {
  let selections = 0;
  const f = fixture([], {
    "/auto": () => Response.json({ selected_model: model("picked", "/chat/completions"), session_token: session + ++selections }),
    "/chat/completions": body => {
      if (body.tools?.some((t: any) => t.function?.name === "permission_decision")) {
        return chat.toolCompletion(body.model, "permission_decision", { decision: "clear", rationale: "fixture review" });
      }
      if (body.messages.some((m: any) => m.role === "tool")) return chat.completion(body.model, "finished");
      return chat.toolCompletion(body.model, "shell", { request: { action: "run", command: "python3 -c 'print(42)'" } });
    },
  });
  try {
    const result = await runFx(["ask", "--auto", "--provider", "copilot", "--no-save", "Run the Python snippet"], f.options);
    expect(result.code).toBe(0);
    const calls = f.requests.filter(r => r.path === "/chat/completions");
    expect(calls.map(r => r.headers["x-initiator"])).toEqual(["user", "agent", "agent"]);
    expect(calls.map(r => r.headers["copilot-session-token"])).toEqual([session + 1, session + 2, session + 3]);
    expect(calls[1].body.tools[0].function.name).toBe("permission_decision");
    expect(calls[1].body.messages.some((m: any) => m.role === "assistant")).toBe(false);
    expect(JSON.stringify(calls[2].body.messages.at(-1))).toContain("42");
    expect(result.stdout).toContain("finished");
  } finally { f.close(); }
}, timeoutMs);

test("Copilot reports router failures without exposing the refusal body", async () => {
  const f = fixture([], {
    "/auto": () => new Response("refused " + token, { status: 400 }),
  });
  try {
    const result = await runFx(["ask", "--provider", "copilot", "--no-save", "hi"], f.options);
    expect(result.code).not.toBe(0);
    expect(result.stderr + result.stdout).toContain("Fusion Auto");
    expect(result.stderr + result.stdout).not.toContain(token);
    expect(result.stderr + result.stdout).not.toContain("ProviderAdmissionMissing");
  } finally { f.close(); }
}, timeoutMs);
