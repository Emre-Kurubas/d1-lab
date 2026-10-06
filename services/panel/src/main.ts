// Panel = AHP client. Talks ONLY to ahp-host. Message shapes follow the
// placeholder protocol in services/ahp-host/src/protocol.ts; update both together
// when the real AHP v0.9 client is pinned.

type LabEvent = {
  event_id: string;
  event_kind: string;
  category: string;
  observed_at: string;
  lab_device_id: string;
};
type Snapshot = { session_id: string; mcp_state: string; status: Record<string, unknown>; events: LabEvent[] };

const AHP_URL = import.meta.env.VITE_AHP_URL ?? "ws://localhost:8080";
const PROTOCOL_VERSION = "0.9.0";
const MAX_ROWS = 200;

const $ = (id: string) => document.getElementById(id)!;
const events = new Map<string, LabEvent>();
let backoff = 500;

function setBadge(id: string, text: string, tone: "ok" | "warn" | "bad" | "muted") {
  const el = $(id);
  el.textContent = text;
  el.className = `badge ${tone}`;
}

function render() {
  const body = $("events");
  const rows = [...events.values()].slice(-MAX_ROWS).reverse();
  body.replaceChildren(
    ...rows.map((e) => {
      const tr = document.createElement("tr");
      for (const [value, cls] of [
        [e.observed_at, ""],
        [e.lab_device_id, ""],
        [e.event_kind, ""],
        [e.category, ""],
        [e.event_id.slice(0, 8), "id"],
      ] as const) {
        const td = document.createElement("td");
        td.textContent = value; // never innerHTML: event data is untrusted
        if (cls) td.className = cls;
        tr.append(td);
      }
      return tr;
    }),
  );
}

function applySnapshot(s: Snapshot) {
  events.clear(); // reconnect = replace state with the fresh snapshot, no duplicates
  for (const e of s.events) events.set(e.event_id, e);
  applyMcpState(s.mcp_state);
  applyStatus(s.status);
  render();
}

function applyMcpState(state: string) {
  setBadge("mcp", `mcp: ${state}`, state === "ready" ? "ok" : state === "error" ? "bad" : "warn");
}

function applyStatus(status: Record<string, unknown>) {
  if (!status.schema_version) return;
  $("versions").textContent =
    `schema ${status.schema_version} · redaction ${status.redaction_version} · policy ${status.policy_version}`;
}

function connect() {
  const ws = new WebSocket(AHP_URL);
  setBadge("conn", "connecting", "warn");

  ws.onopen = () => {
    ws.send(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: PROTOCOL_VERSION } }));
  };

  ws.onmessage = (msg) => {
    const data = JSON.parse(msg.data);
    if (data.id === 1 && data.result) {
      backoff = 500;
      setBadge("conn", `connected · ${data.result.protocolVersion}`, "ok");
      applySnapshot(data.result.snapshot);
    } else if (data.id === 1 && data.error) {
      setBadge("conn", `rejected: ${data.error.message}`, "bad");
    } else if (data.method === "session/changed") {
      const p = data.params;
      if (p.kind === "event") {
        events.set(p.event.event_id, p.event);
        render();
      } else if (p.kind === "mcp_state") applyMcpState(p.state);
      else if (p.kind === "status") applyStatus(p.status);
    }
  };

  ws.onclose = () => {
    setBadge("conn", "disconnected · retrying", "bad");
    setTimeout(connect, backoff);
    backoff = Math.min(backoff * 2, 10_000);
  };
}

connect();
