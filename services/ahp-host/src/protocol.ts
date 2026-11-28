/**
 * ⚠ PLACEHOLDER PROTOCOL — NOT AHP v0.9.
 *
 * The method names and message shapes below are scaffold stand-ins with the
 * same *behaviour* the report requires from AHP:
 *   - version negotiation that fails closed outside 0.9.x (no silent downgrade)
 *   - an initial snapshot, and a fresh snapshot after reconnect
 *   - read-only clients: any method other than initialize is refused
 *
 * Person C: replace this file with the pinned AHP TypeScript package
 * (spec/v0.9.0, TypeScript v0.9.0, commit 6070633) and map session.ts onto
 * the real AHP session/turn/tool/approval/error model. Keep the
 * version and origin checks.
 */
import { randomUUID } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { WebSocketServer, type WebSocket } from "ws";
import { audit } from "./audit.js";
import { config } from "./config.js";
import { session } from "./session.js";

const SUPPORTED = /^0\.9\.\d+$/;

type Rpc = { jsonrpc: "2.0"; id?: number | string; method?: string; params?: Record<string, unknown> };

export function startServer(): void {
  const wss = new WebSocketServer({
    port: config.port,
    maxPayload: 16 * 1024,
    verifyClient: ({ origin }: { origin: string }) => config.allowedOrigins.includes(origin),
  });

  wss.on("connection", (ws: WebSocket, _req: IncomingMessage) => {
    const clientSessionId = randomUUID();
    let initialized = false;
    // Live updates start only once the initialize response is on the wire, so a
    // client always reads that response first, never a session/changed.
    let live = false;

    const send = (msg: object) => ws.readyState === ws.OPEN && ws.send(JSON.stringify({ jsonrpc: "2.0", ...msg }));
    const onChange = (change: object) => live && send({ method: "session/changed", params: change });
    session.on("change", onChange);

    ws.on("message", async (data) => {
      let msg: Rpc;
      try {
        msg = JSON.parse(data.toString());
      } catch {
        return send({ id: null, error: { code: -32700, message: "parse error" } });
      }

      if (msg.method === "initialize" && !initialized) {
        const version = String(msg.params?.protocolVersion ?? "");
        if (!SUPPORTED.test(version)) {
          await audit({ action: "session_rejected", outcome: "invalid", reason_code: "version_mismatch", correlation: { session_id: clientSessionId } });
          send({ id: msg.id, error: { code: -32000, message: `unsupported protocol version ${version}; need 0.9.x` } });
          return ws.close(1002, "version mismatch");
        }
        initialized = true;
        await audit({ action: "session_opened", outcome: "n/a", correlation: { session_id: clientSessionId } });
        // No await between these two lines: changes before this point are in the
        // snapshot, changes after it arrive as session/changed.
        send({ id: msg.id, result: { protocolVersion: "0.9.0", clientSessionId, snapshot: session.snapshot() } });
        live = true;
        return;
      }

      // Read-only surface: nothing else is callable from a panel.
      send({ id: msg.id ?? null, error: { code: -32601, message: "method not allowed" } });
    });

    ws.on("close", () => {
      session.off("change", onChange);
      if (initialized) void audit({ action: "session_closed", outcome: "n/a", correlation: { session_id: clientSessionId } });
    });
  });

  console.log(`ahp-host listening on :${config.port}`);
}
