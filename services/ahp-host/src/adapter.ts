/**
 * Adapter / harness: the only component that talks to mcp-server.
 * Polls the read-only tools and maps results into session state.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { audit } from "./audit.js";
import { config } from "./config.js";
import { session, type LabEvent } from "./session.js";

let client: Client;

export async function connectMcp(): Promise<void> {
  client = new Client({ name: "d1-ahp-host", version: "0.1.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(config.mcpUrl)));

  // Fail closed if the advertised tool surface differs from the contract in
  // either direction. An extra tool is a scope change (D1-2), not a feature.
  const advertised = new Set((await client.listTools()).tools.map((t) => t.name));
  const extra = [...advertised].filter((n) => !config.allowedTools.has(n));
  const missing = [...config.allowedTools].filter((n) => !advertised.has(n));
  if (extra.length || missing.length) {
    await audit({ action: "stop", outcome: "stop", stop_class: "policy_violation", reason_code: "tool_surface_mismatch", correlation: {} });
    throw new Error(`MCP tool surface mismatch. extra=${extra} missing=${missing}`);
  }
  session.setMcpState("ready");
}

async function call<T>(name: string, args: Record<string, unknown> = {}): Promise<T> {
  if (!config.allowedTools.has(name)) throw new Error(`tool not allowed: ${name}`);
  const result = await client.callTool({ name, arguments: args });
  if (result.isError) throw new Error(`${name} failed`);
  const content = result.content as { type: string; text?: string }[];
  const text = content.find((c) => c.type === "text")?.text;
  if (!text) throw new Error(`${name} returned no text content`);
  return JSON.parse(text) as T;
}

export function startPolling(): void {
  let cursor: string | null = null;
  let tick = 0;
  const loop = async () => {
    try {
      const { events } = await call<{ events: LabEvent[] }>("lab.telemetry.read", { after_event_id: cursor, limit: 50 });
      for (const e of events) session.addEvent(e);
      if (events.length) cursor = events[events.length - 1]!.event_id;

      if (tick++ % 5 === 0) session.setStatus(await call("lab.session.status"));
      session.setMcpState("ready");
    } catch (err) {
      session.setMcpState("error");
      console.error("poll failed:", (err as Error).message);
    } finally {
      setTimeout(loop, config.pollMs);
    }
  };
  void loop();
}
