import { EventEmitter } from "node:events";
import { randomUUID } from "node:crypto";

export type LabEvent = {
  event_id: string;
  event_kind: "boot" | "connection_state" | "status_code";
  category: string;
  observed_at: string;
  lab_device_id: string;
  source_label: string;
  schema_version: string;
  redaction_version: string;
};

export type McpState = "initializing" | "ready" | "error";

const MAX_EVENTS = 200;

/** Single shared session state. All connected panels see the same thing. */
class Session extends EventEmitter {
  readonly id = randomUUID();
  private events: LabEvent[] = [];
  private status: Record<string, unknown> = {};
  private mcpState: McpState = "initializing";

  addEvent(e: LabEvent) {
    this.events.push(e);
    if (this.events.length > MAX_EVENTS) this.events.shift();
    this.emit("change", { kind: "event", event: e });
  }

  setStatus(status: Record<string, unknown>) {
    this.status = status;
    this.emit("change", { kind: "status", status });
  }

  setMcpState(state: McpState) {
    if (state === this.mcpState) return;
    this.mcpState = state;
    this.emit("change", { kind: "mcp_state", state });
  }

  snapshot() {
    return { session_id: this.id, mcp_state: this.mcpState, status: this.status, events: [...this.events] };
  }
}

export const session = new Session();
