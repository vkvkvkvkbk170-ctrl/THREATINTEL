// THREATINTEL Auto Preview
// Opens the website inside VS Code (built-in Simple Browser) once the Flask server answers.
// It only does anything in a folder that contains run.py and app.py, so it is safe to leave loaded.
const vscode = require("vscode");
const fs = require("fs");
const path = require("path");
const http = require("http");
const { execFile } = require("child_process");

let terminal = null;
let statusItem = null;

function workspaceRoot() {
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || !folders.length) return null;
  const root = folders[0].uri.fsPath;
  return fs.existsSync(path.join(root, "run.py")) && fs.existsSync(path.join(root, "app.py")) ? root : null;
}

function readPort(root) {
  const configured = vscode.workspace.getConfiguration("threatintel").get("port");
  if (configured && configured > 0) return configured;
  try {
    const env = fs.readFileSync(path.join(root, ".env"), "utf8");
    const m = env.match(/^\s*PORT\s*=\s*"?(\d{2,5})"?\s*$/m);
    if (m) return parseInt(m[1], 10);
  } catch (e) { /* .env is created by run.py on first start */ }
  return 5000;
}

function isUp(port) {
  return new Promise((resolve) => {
    const req = http.get({ host: "127.0.0.1", port, path: "/api/dashboard/stats", timeout: 1500 }, (res) => {
      res.resume();
      resolve(res.statusCode === 200);
    });
    req.on("timeout", () => { req.destroy(); resolve(false); });
    req.on("error", () => resolve(false));
  });
}

async function waitUntilUp(port, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (await isUp(port)) return true;
    await new Promise((r) => setTimeout(r, 1000));
  }
  return false;
}

function findPython() {
  const candidates = process.platform === "win32"
    ? [["py", ["-3"]], ["python", []], ["python3", []]]
    : [["python3", []], ["python", []]];
  const tryNext = (i) => new Promise((resolve) => {
    if (i >= candidates.length) return resolve(null);
    const [cmd, pre] = candidates[i];
    execFile(cmd, [...pre, "--version"], { timeout: 8000 }, (err, stdout, stderr) => {
      const out = String(stdout || "") + String(stderr || "");
      if (!err && /Python 3\.(\d+)/.test(out) && parseInt(out.match(/Python 3\.(\d+)/)[1], 10) >= 10) resolve({ cmd, pre });
      else resolve(tryNext(i + 1));
    });
  });
  return tryNext(0);
}

async function startServer(root) {
  const py = await findPython();
  if (!py) {
    vscode.window.showErrorMessage("THREATINTEL needs Python 3.10 or newer. Install it from python.org, then run 'THREATINTEL: Start or restart the server'.");
    return false;
  }
  if (terminal) { try { terminal.dispose(); } catch (e) { /* already closed */ } }
  terminal = vscode.window.createTerminal({
    name: "THREATINTEL server", cwd: root, shellPath: py.cmd, shellArgs: [...py.pre, "run.py", "--no-browser"],
  });
  terminal.show(true); // show the log, keep focus where it is
  return true;
}

function hasBrowserTab() {
  try {
    for (const group of vscode.window.tabGroups.all) {
      for (const tab of group.tabs) {
        const input = tab.input;
        if (input && typeof input.viewType === "string" && /simpleBrowser/i.test(input.viewType)) return true;
      }
    }
  } catch (e) { /* older VS Code without tabGroups */ }
  return false;
}

async function openSite(url, force) {
  if (!force && hasBrowserTab()) return;
  try {
    await vscode.commands.executeCommand("simpleBrowser.api.open", vscode.Uri.parse(url), {
      viewColumn: vscode.ViewColumn.Active, preserveFocus: false,
    });
  } catch (e1) {
    try {
      await vscode.commands.executeCommand("simpleBrowser.show", url);
    } catch (e2) {
      vscode.env.openExternal(vscode.Uri.parse(url));
    }
  }
}

async function launch(root, forceRestart) {
  const port = readPort(root);
  const url = `http://127.0.0.1:${port}`;
  setStatus("$(sync~spin) THREATINTEL starting", url);
  if (forceRestart || !(await isUp(port))) {
    if (!(await startServer(root))) { setStatus("$(error) THREATINTEL", "Python not found"); return; }
  }
  // First run installs libraries, so allow a few minutes.
  const ready = await waitUntilUp(port, 5 * 60 * 1000);
  if (!ready) {
    setStatus("$(warning) THREATINTEL", "Server did not start - open the THREATINTEL server terminal");
    vscode.window.showWarningMessage("THREATINTEL did not start. Open the 'THREATINTEL server' terminal to see why.");
    return;
  }
  setStatus("$(shield) THREATINTEL", `Open ${url}`);
  await openSite(url, forceRestart);
}

function setStatus(text, tooltip) {
  if (!statusItem) return;
  statusItem.text = text;
  statusItem.tooltip = tooltip;
  statusItem.show();
}

function activate(context) {
  const root = workspaceRoot();
  if (!root) return;

  statusItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusItem.command = "threatintel.openSite";
  context.subscriptions.push(statusItem);

  context.subscriptions.push(
    vscode.commands.registerCommand("threatintel.openSite", async () => {
      const port = readPort(root);
      if (!(await isUp(port))) await launch(root, false);
      else await openSite(`http://127.0.0.1:${port}`, true);
    }),
    vscode.commands.registerCommand("threatintel.startServer", () => launch(root, true)),
    vscode.commands.registerCommand("threatintel.stopServer", () => {
      if (terminal) { terminal.dispose(); terminal = null; }
      setStatus("$(circle-slash) THREATINTEL stopped", "Run 'THREATINTEL: Start or restart the server'");
    })
  );

  setStatus("$(shield) THREATINTEL", "Open the website");
  if (vscode.workspace.getConfiguration("threatintel").get("autoStart")) launch(root, false);
}

function deactivate() {
  if (terminal) { try { terminal.dispose(); } catch (e) { /* ignore */ } }
}

module.exports = { activate, deactivate };
