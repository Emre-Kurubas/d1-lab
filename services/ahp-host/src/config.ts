import { readFileSync } from "node:fs";

const contractsDir = process.env.CONTRACTS_DIR ?? "/contracts";
const toolsContract = JSON.parse(readFileSync(`${contractsDir}/mcp-tools.json`, "utf8")) as {
  policy_version: string;
  tools: { name: string }[];
};

export const config = {
  port: Number(process.env.PORT ?? 8080),
  mcpUrl: process.env.MCP_URL ?? "http://mcp-server:8000/mcp",
  auditUrl: process.env.AUDIT_URL ?? "http://audit:7100/records",
  pollMs: Number(process.env.POLL_MS ?? 1000),
  allowedOrigins: (process.env.ALLOWED_ORIGINS ?? "http://localhost:5173,http://127.0.0.1:5173").split(","),
  allowedTools: new Set(toolsContract.tools.map((t) => t.name)),
  versions: {
    schema_version: "1.0.0",
    redaction_version: process.env.REDACTION_VERSION ?? "1.0.0",
    policy_version: toolsContract.policy_version,
  },
};
