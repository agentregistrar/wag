import { spawn } from "node:child_process";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to allocate ephemeral port")));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function waitForReady(url: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.status === 200) return;
    } catch {
      // Server not listening yet.
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

const port = await getFreePort();
const tsxBin = path.join(dir, "node_modules", ".bin", "tsx");
const serverProc = spawn(tsxBin, ["server.ts", "--port", String(port)], {
  cwd: dir,
  stdio: ["ignore", "inherit", "inherit"],
});

try {
  await waitForReady(
    `http://127.0.0.1:${port}/.well-known/oauth-protected-resource`,
  );

  const clientExitCode = await new Promise<number>((resolve, reject) => {
    const clientProc = spawn(
      tsxBin,
      ["client.ts", "--url", `http://127.0.0.1:${port}/mcp`],
      { cwd: dir, stdio: "inherit" },
    );
    clientProc.on("error", reject);
    clientProc.on("exit", (code) => resolve(code ?? 1));
  });

  process.exitCode = clientExitCode;
} finally {
  serverProc.kill("SIGTERM");
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      serverProc.kill("SIGKILL");
      resolve();
    }, 3_000);
    serverProc.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}
