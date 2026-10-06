import { config } from "./config.js";

type AuditRecord = {
  action: "session_opened" | "session_closed" | "session_rejected" | "stop";
  outcome: "valid" | "invalid" | "stop" | "n/a";
  reason_code?: string;
  stop_class?: "policy_violation";
  correlation: { session_id?: string };
};

export async function audit(record: AuditRecord): Promise<boolean> {
  try {
    const res = await fetch(config.auditUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source_label: "ahp", versions: config.versions, ...record }),
      signal: AbortSignal.timeout(2000),
    });
    return res.status === 201;
  } catch {
    return false;
  }
}
