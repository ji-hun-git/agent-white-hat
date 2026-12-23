// The Node.js half of bench/webbench.py: microseconds each guard takes to decide on one ordinary request.
//   node bench/webbench.mjs ours|redme ENGINE.mjs ROWS.json   (a list of { method, url, headers, data })
import dns from "node:dns";
import { readFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";
import { pathToFileURL } from "node:url";

const [which, path, file] = process.argv.slice(2);
for (const key of Object.keys(process.env)) if (key.startsWith("REDME_SHIELD")) delete process.env[key];
process.env.REDME_SHIELD_SEED = "a fixed seed for the benchmark, 32+ characters";
const off = () => { throw new Error("the network is off in this benchmark"); };
globalThis.fetch = async () => off();
net.connect = net.createConnection = dns.lookup = dns.reverse = dns.resolve = off;
dns.promises.reverse = dns.promises.lookup = dns.promises.resolve = async () => off();
syncBuiltinESMExports();

const engine = await import(pathToFileURL(path).href);
const rows = JSON.parse(readFileSync(file, "utf8")).map((r, n) => {
  const at = r.url.indexOf("?"), raw = at < 0 ? r.url : r.url.slice(0, at);
  let decoded = raw;
  try { decoded = decodeURIComponent(raw); } catch { /* as sent */ }
  return { method: r.method, raw, decoded, query: at < 0 ? "" : r.url.slice(at + 1), peer: `45.1.${1 + (n % 250)}.3`,
    headers: Object.fromEntries(Object.entries(r.headers).map(([k, v]) => [k.toLowerCase(), String(v)])), body: Buffer.from(r.data || "") };
});
let decide;
if (which === "ours") {
  const guard = new engine.Guard({ onEvent() {} });
  decide = (r) => guard.before({ method: r.method, path: r.raw, query: r.query, headers: r.headers, peer: r.peer, body: r.body });
} else {
  const shield = new engine.Shield();
  decide = (r) => shield.decideRequest({ method: r.method, path: r.decoded, query: r.query, host: r.headers.host ?? "app.example", clientIp: r.peer, headers: r.headers });
}
for (let round = 0; round < 3; round++) for (const r of rows) decide(r);
const costs = rows.map((r) => { const t = process.hrtime.bigint(); decide(r); return Number(process.hrtime.bigint() - t) / 1000; }).sort((a, b) => a - b);
const pick = (q) => Math.round(costs[Math.floor(costs.length * q)] * 10) / 10;
console.log(JSON.stringify({ p50: pick(0.5), p99: pick(0.99) }));
process.exit(0);
