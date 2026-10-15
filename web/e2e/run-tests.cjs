const { spawn, spawnSync } = require("node:child_process");
const { existsSync, mkdtempSync, mkdirSync, rmSync } = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const webRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(webRoot, "..");
const localPython = path.join(repoRoot, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
const python = process.env.RUNFLECT_E2E_PYTHON || (existsSync(localPython) ? localPython : "python");
const apiScript = path.join(webRoot, "e2e", "serve_api.py");
const apiUrl = "http://127.0.0.1:18765";
const emptyApiUrl = "http://127.0.0.1:18766";
const webUrl = "http://127.0.0.1:13000";
const processes = [];
let fixtureRoot;

function stop(child) {
  if (!child || child.exitCode !== null) return;
  if (process.platform === "win32" && child.pid) {
    spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
  } else if (child.pid) {
    try { process.kill(-child.pid, "SIGTERM"); } catch { child.kill("SIGTERM"); }
  }
}

function cleanup() {
  for (const child of processes) stop(child);
  if (!fixtureRoot) return;
  const tempRoot = path.resolve(os.tmpdir());
  const target = path.resolve(fixtureRoot);
  if (path.dirname(target) !== tempRoot || !path.basename(target).startsWith("runflect-web-e2e-")) {
    throw new Error("Refusing to clean an E2E fixture path outside the dedicated temporary directory.");
  }
  rmSync(target, { recursive: true, force: true });
  fixtureRoot = undefined;
}

async function waitFor(url) {
  let lastError;
  for (let attempt = 0; attempt < 120; attempt += 1) {
    for (const child of processes) {
      if (child.exitCode !== null) throw new Error(`E2E server exited early with code ${child.exitCode}`);
    }
    try {
      const response = await fetch(url);
      if (response.ok) return;
      lastError = new Error(`Readiness check returned ${response.status}: ${url}`);
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`E2E server did not become ready: ${url}; ${lastError}`);
}

async function main() {
  const env = {
    ...process.env,
    NEXT_PUBLIC_RUNFLECT_API_URL: apiUrl,
  };
  const npmCli = process.env.npm_execpath;
  const build = npmCli
    ? spawnSync(process.execPath, [npmCli, "run", "build"], { cwd: webRoot, env, stdio: "inherit" })
    : spawnSync(process.platform === "win32" ? "npm.cmd" : "npm", ["run", "build"], { cwd: webRoot, env, shell: process.platform === "win32", stdio: "inherit" });
  if (build.error) throw build.error;
  if (build.status !== 0) return build.status ?? 1;

  fixtureRoot = mkdtempSync(path.join(os.tmpdir(), "runflect-web-e2e-"));
  const populatedFixture = path.join(fixtureRoot, "populated");
  const emptyFixture = path.join(fixtureRoot, "empty");
  mkdirSync(populatedFixture);
  mkdirSync(emptyFixture);
  const pythonPath = `${repoRoot}${path.delimiter}${path.join(repoRoot, "src")}`;
  processes.push(spawn(python, [apiScript], {
    cwd: webRoot,
    env: { ...env, PYTHONPATH: pythonPath, RUNFLECT_E2E_DATA_DIR: populatedFixture, RUNFLECT_E2E_API_PORT: "18765", RUNFLECT_E2E_WEB_PORT: "13000", RUNFLECT_E2E_EMPTY: "" },
    detached: process.platform !== "win32",
    stdio: "inherit",
  }));
  processes.push(spawn(python, [apiScript], {
    cwd: webRoot,
    env: { ...env, PYTHONPATH: pythonPath, RUNFLECT_E2E_DATA_DIR: emptyFixture, RUNFLECT_E2E_API_PORT: "18766", RUNFLECT_E2E_WEB_PORT: "13000", RUNFLECT_E2E_EMPTY: "1" },
    detached: process.platform !== "win32",
    stdio: "inherit",
  }));
  processes.push(spawn(process.execPath, [path.join(webRoot, "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", "13000"], {
    cwd: webRoot,
    env,
    detached: process.platform !== "win32",
    stdio: "inherit",
  }));

  await Promise.all([waitFor(`${apiUrl}/api/health`), waitFor(`${emptyApiUrl}/api/health`), waitFor(webUrl)]);
  const playwrightCli = require.resolve("@playwright/test/cli");
  const tests = spawnSync(process.execPath, [playwrightCli, "test", ...process.argv.slice(2)], { cwd: webRoot, env, stdio: "inherit" });
  if (tests.error) throw tests.error;
  return tests.status ?? 1;
}

main().then((code) => {
  cleanup();
  process.exit(code);
}).catch((error) => {
  console.error(error);
  cleanup();
  process.exit(1);
});

process.on("SIGINT", () => {
  cleanup();
  process.exit(130);
});
