import { connectMcp, startPolling } from "./adapter.js";
import { startServer } from "./protocol.js";

async function main() {
  // Retry until mcp-server is up, but exit on a tool-surface mismatch.
  for (;;) {
    try {
      await connectMcp();
      break;
    } catch (err) {
      const message = (err as Error).message;
      if (message.startsWith("MCP tool surface mismatch")) {
        console.error(message);
        process.exit(1);
      }
      console.warn("mcp-server not ready:", message);
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  startPolling();
  startServer();
}

void main();
