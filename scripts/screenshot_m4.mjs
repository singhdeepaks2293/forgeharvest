#!/usr/bin/env node
// Headless-Chromium GUI screenshots via CDP (no npm deps; Node >=22 WebSocket).
// Usage: node scripts/screenshot_m4.mjs <baseUrl> <token> <outDir>
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync } from "node:fs";
const [base, token, outDir] = process.argv.slice(2);
mkdirSync(outDir, { recursive: true });
const chrome = process.env.CHROME || "/opt/meta-chromium/chrome";
const port = 19333;
const proc = spawn(chrome, ["--headless=new", "--no-sandbox", "--disable-gpu",
  `--remote-debugging-port=${port}`, "--window-size=1280,900", "about:blank"],
  { stdio: "ignore" });
const sleep = ms => new Promise(r => setTimeout(r, ms));
let ws, id = 0; const pending = new Map();
function send(method, params = {}) {
  return new Promise((res, rej) => { const i = ++id; pending.set(i, { res, rej });
    ws.send(JSON.stringify({ id: i, method, params })); });
}
try {
  let targets;
  for (let i = 0; i < 50; i++) {
    try { targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); break; }
    catch { await sleep(200); }
  }
  const page = targets.find(t => t.type === "page");
  ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => ws.onopen = r);
  ws.onmessage = e => { const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id).res(m.result); pending.delete(m.id); } };
  await send("Page.enable"); await send("Runtime.enable");
  await send("Page.navigate", { url: base + "/" });
  await sleep(1200);
  const ev = async expr => (await send("Runtime.evaluate",
    { expression: expr, returnByValue: true, awaitPromise: true })).result?.value;
  await ev(`sessionStorage.setItem("fh_token", ${JSON.stringify(token)}); login()`);
  await sleep(1500);
  const screens = ["Dashboard","Devices","Adapters","Collect","Identify","Commands",
    "Observed","Populator","Jobs","Consumers","Settings"];
  for (const s of screens) {
    await ev(`go(${JSON.stringify(s)})`);
    await sleep(900);
    const text = await ev(`document.getElementById("main").innerText.slice(0,120)`);
    const shot = await send("Page.captureScreenshot", { format: "png" });
    writeFileSync(`${outDir}/gui-${s.toLowerCase()}.png`, Buffer.from(shot.data, "base64"));
    console.log(`SHOT ${s} :: ${String(text).replace(/\n/g, " | ")}`);
  }
} finally { try { ws?.close(); } catch {} proc.kill(); }
