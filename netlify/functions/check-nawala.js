// Netlify Function: cek domain diblokir — TrustPositif (exact match) lalu DNS multi-ISP
// + cache TrustPositif dari GitHub raw repo Anda (parts/trustpositif-partXX.txt.gz)
// + untuk domain tidak listed: kueri 5 ISP paralel (IndiHome, Telkomsel, Biznet, First Media, MyRepublic)
// Endpoint: POST /api/check-nawala

import dgram from "node:dgram";
import { randomInt } from "node:crypto";
import { gunzipSync } from "node:zlib";

/* ============================================================
   ISP UTAMA
   ============================================================ */
const ISP_RESOLVERS = [
  { name: "IndiHome",   ip: "118.98.44.10" },
  { name: "Telkomsel",  ip: "198.0.0.1" },
  { name: "Biznet",     ip: "180.131.144.144" },
  { name: "FirstMedia", ip: "103.12.160.2" },
  { name: "MyRepublic", ip: "202.152.2.2" },
];

const GOOGLE_DOH = "https://dns.google/resolve";
const TRUSTPOSITIF_CHECKER_URL = "https://trustpositif.smbgroup.io";
const TRUSTPOSITIF_CHECKER_TIMEOUT_MS = 5000;
const REJECTED_CHECKER_SESSION_STATUSES = new Set([301, 302, 303, 307, 308, 401, 403]);
const CHECKER_OUTAGE_MESSAGE = "Kominfo sedang gangguan, silakan coba lagi nanti.";
const CHECKER_OUTAGE_PATTERN = /kominfo\s+sedang\s+(?:mengalami\s+)?gangguan[\s,;:.-]*silakan\s+coba\s+lagi\s+nanti/i;
const CHECKER_RATE_LIMIT_PATTERN = /"(?:response|status|code)"\s*:\s*"?429"?/i;

// Netlify can cold-start functions, so this cache lasts for the lifetime of a warm instance.
let cachedCheckerSession = null;
let checkerLoginInFlight = null;

const BLOCK_IPS = new Set([
  "36.86.63.185",
  "36.86.63.182",
  "195.35.23.222",
  "103.155.26.2",
  "103.155.26.3",
  "103.155.26.4",
  "103.155.26.5",
  "103.155.26.6",
  "103.155.26.7",
  "103.155.26.8",
  "202.169.46.100",
]);

/* ============================================================
   CACHE TRUSTPOSITIF — BACA PART GZIP DARI GITHUB RAW
   ============================================================ */
const GITHUB_REPO = "hatori889/trustpositif-access";
const GITHUB_PART_BASE = `https://raw.githubusercontent.com/${GITHUB_REPO}/main/parts/trustpositif-part`;

const TRUSTPOSITIF_FALLBACK_URLS = [
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/doh-onlydomains.txt",
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/gambling-onlydomains.txt",
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/nsfw-onlydomains.txt",
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/fake-onlydomains.txt",
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/anti.piracy-onlydomains.txt",
];

const TP_TTL_MS = 24 * 60 * 60 * 1000;

let tpCache = { set: new Set(), fetchedAt: 0, loaded: false, sources: [] };

function parseDomainList(text, outSet) {
  for (const line of text.split(/\r?\n/)) {
    const s = line.trim().toLowerCase();
    if (!s || s.startsWith("#") || s.startsWith("!")) continue;
    const clean = s.replace(/^\|\|/, "").replace(/\^.*$/, "").replace(/^\./, "");
    if (clean && clean.includes(".")) outSet.add(clean);
  }
}

async function loadTrustPositif() {
  if (tpCache.loaded && (Date.now() - tpCache.fetchedAt) < TP_TTL_MS) {
    return tpCache.set;
  }
  const all = new Set();
  const okSources = [];

  for (let i = 0; i <= 60; i += 8) {
    const parts = await Promise.all(
      Array.from({ length: Math.min(8, 61 - i) }, async (_, offset) => {
        const num = String(i + offset).padStart(2, "0");
        try {
          const res = await fetch(`${GITHUB_PART_BASE}${num}.txt.gz`, {
            signal: AbortSignal.timeout(10000),
          });
          if (!res.ok) return null;
          return { num, buf: new Uint8Array(await res.arrayBuffer()) };
        } catch (e) {
          return null;
        }
      })
    );

    let foundMissingPart = false;
    for (const part of parts) {
      if (!part) {
        foundMissingPart = true;
        break;
      }
      let text;
      try {
        text = gunzipSync(part.buf).toString("utf8");
      } catch (e) {
        text = Buffer.from(part.buf).toString("utf8");
      }
      const before = all.size;
      parseDomainList(text, all);
      okSources.push(`part${part.num} (+${all.size - before})`);
    }
    if (foundMissingPart) break;
  }

  if (all.size === 0) {
    for (const url of TRUSTPOSITIF_FALLBACK_URLS) {
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(25000) });
        if (!res.ok) continue;
        const text = await res.text();
        parseDomainList(text, all);
        okSources.push(url.split("/").pop());
      } catch (e) { /* skip */ }
    }
  }

  tpCache = { set: all, fetchedAt: Date.now(), loaded: okSources.length > 0, sources: okSources };
  return all;
}

/* ============================================================
   EXACT MATCH — cek domain persis, BUKAN parent
   ============================================================ */
function isListedInTrustPositif(domain, set) {
  if (!set || set.size === 0) return false;
  return set.has(domain);
}

/* ============================================================
   DNS UDP QUERY
   ============================================================ */
function buildDnsQuery(domain, type = 1) {
  const id = randomInt(0, 65535);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const labels = domain.split(".").filter(Boolean);
  const parts = [header];
  for (const label of labels) {
    const b = Buffer.from(label, "ascii");
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0]));
  const qtail = Buffer.alloc(4);
  qtail.writeUInt16BE(type, 0);
  qtail.writeUInt16BE(1, 2);
  parts.push(qtail);
  return Buffer.concat(parts);
}

function skipName(buf, offset) {
  while (true) {
    const len = buf[offset];
    if (len === 0) return offset + 1;
    if ((len & 0xc0) === 0xc0) return offset + 2;
    offset += 1 + len;
  }
}

function readName(buf, offset) {
  const labels = [];
  let jumped = false, origOffset = offset;
  while (true) {
    const len = buf[offset];
    if (len === 0) { offset++; break; }
    if ((len & 0xc0) === 0xc0) {
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1];
      if (!jumped) { origOffset = offset + 2; jumped = true; }
      offset = ptr; continue;
    }
    labels.push(buf.slice(offset + 1, offset + 1 + len).toString("ascii"));
    offset += 1 + len;
  }
  return { name: labels.join("."), nextOffset: jumped ? origOffset : offset };
}

function parseDnsResponse(buf) {
  const flags = buf.readUInt16BE(2);
  const rcode = flags & 0x0f;
  const qdcount = buf.readUInt16BE(4);
  const ancount = buf.readUInt16BE(6);
  const nscount = buf.readUInt16BE(8);
  const arcount = buf.readUInt16BE(10);
  let offset = 12;
  for (let i = 0; i < qdcount; i++) offset = skipName(buf, offset) + 4;

  const answers = [];
  const edns = [];
  for (let i = 0; i < ancount; i++) {
    const n = readName(buf, offset); offset = n.nextOffset;
    const type = buf.readUInt16BE(offset);
    const rdlen = buf.readUInt16BE(offset + 8);
    const rdataStart = offset + 10;
    if (type === 1 && rdlen === 4) {
      const ip = `${buf[rdataStart]}.${buf[rdataStart+1]}.${buf[rdataStart+2]}.${buf[rdataStart+3]}`;
      answers.push({ type: "A", data: ip });
    } else if (type === 5) {
      const cname = readName(buf, rdataStart).name;
      answers.push({ type: "CNAME", data: cname });
    }
    offset = rdataStart + rdlen;
  }
  for (let i = 0; i < nscount; i++) offset = skipName(buf, offset) + 10 + buf.readUInt16BE(offset + 8);
  for (let i = 0; i < arcount; i++) {
    const n = readName(buf, offset); offset = n.nextOffset;
    const type = buf.readUInt16BE(offset);
    const rdlen = buf.readUInt16BE(offset + 8);
    const rdataStart = offset + 10;
    if (type === 41 && rdlen > 4) {
      const opt = buf.slice(rdataStart + 4, rdataStart + rdlen);
      let p = 0;
      while (p + 4 <= opt.length) {
        const optCode = opt.readUInt16BE(p);
        const optLen = opt.readUInt16BE(p + 2);
        const optVal = opt.slice(p + 4, p + 4 + optLen);
        if (optCode === 15) edns.push(optVal.toString("utf8"));
        p += 4 + optLen;
      }
    }
    offset = rdataStart + rdlen;
  }
  return { rcode, answers, edns };
}

function queryUdp(domain, type, resolver, timeout = 2500) {
  return new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    const query = buildDnsQuery(domain, type);
    let done = false;
    const finish = (val) => {
      if (done) return; done = true;
      try { sock.close(); } catch(e){}
      resolve(val);
    };
    const timer = setTimeout(() => finish({ error: "timeout" }), timeout);
    sock.on("error", (e) => { clearTimeout(timer); finish({ error: e.message }); });
    sock.on("message", (msg) => {
      clearTimeout(timer);
      try { finish(parseDnsResponse(msg)); }
      catch (e) { finish({ error: "parse: " + e.message }); }
    });
    sock.send(query, 53, resolver, (err) => {
      if (err) { clearTimeout(timer); finish({ error: err.message }); }
    });
  });
}

async function queryUdpRetry(domain, type, resolver, timeout = 2500, retries = 0) {
  let last = null;
  for (let i = 0; i <= retries; i++) {
    last = await queryUdp(domain, type, resolver, timeout);
    if (!last.error) return last;
    if (i < retries) await new Promise(r => setTimeout(r, 200));
  }
  return last;
}

/* ============================================================
   DoH GOOGLE
   ============================================================ */
async function queryDoh(domain, type = 1) {
  const url = `${GOOGLE_DOH}?name=${encodeURIComponent(domain)}&type=${type}`;
  const res = await fetch(url, {
    headers: { Accept: "application/dns-json" },
    signal: AbortSignal.timeout(2500),
  });
  if (!res.ok) throw new Error("DoH HTTP " + res.status);
  return await res.json();
}

function getCookieHeader(response) {
  const setCookie = response.headers.getSetCookie?.() || [
    response.headers.get("set-cookie") || "",
  ];
  return setCookie
    .flatMap((value) => value.split(/,(?=\s*[^;,\s]+=)/))
    .map((value) => value.split(";", 1)[0].trim())
    .filter((value) => value.includes("="))
    .join("; ");
}

async function loginToChecker(email, password, signal) {
  let loginResponse;
  try {
    loginResponse = await fetch(`${TRUSTPOSITIF_CHECKER_URL}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ email, password }),
      redirect: "manual",
      signal,
    });
  } catch (error) {
    throw checkerError(`login request failed: ${error.message}`, "login");
  }
  const loginData = await readCheckerJson(loginResponse, "login");
  if (!loginData?.status) {
    throw checkerError("checker login was rejected", "login");
  }

  console.info("[check-nawala] checker login successful; session cached in this function instance");
  return { cookies: getCookieHeader(loginResponse) };
}

function checkerError(message, stage, outage = false) {
  const error = new Error(message);
  error.checkerStage = stage;
  error.checkerOutage = outage;
  return error;
}

async function readCheckerJson(response, stage) {
  const text = await response.text();
  const checkerUnavailable = stage === "checker" && (
    response.status === 429 || CHECKER_RATE_LIMIT_PATTERN.test(text)
  );
  if (CHECKER_OUTAGE_PATTERN.test(text) || checkerUnavailable) {
    throw checkerError(CHECKER_OUTAGE_MESSAGE, stage, true);
  }
  if (!response.ok) {
    throw checkerError(`${stage} HTTP ${response.status}`, stage);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw checkerError(`${stage} returned an invalid response`, stage);
  }
}

async function getCheckerSession(email, password, signal) {
  if (cachedCheckerSession) return cachedCheckerSession;
  if (!checkerLoginInFlight) {
    checkerLoginInFlight = loginToChecker(email, password, signal);
  }
  try {
    cachedCheckerSession = await checkerLoginInFlight;
    return cachedCheckerSession;
  } finally {
    checkerLoginInFlight = null;
  }
}

async function requestChecker(domains, cookies, signal) {
  try {
    return await fetch(
      `${TRUSTPOSITIF_CHECKER_URL}/Rest_server/getrecordsname_home`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
          ...(cookies ? { Cookie: cookies } : {}),
        },
        body: new URLSearchParams({ name: domains.join("%0A") }),
        redirect: "manual",
        signal,
      }
    );
  } catch (error) {
    throw checkerError(`checker request failed: ${error.message}`, "checker");
  }
}

async function checkTrustPositifChecker(domains) {
  const email = process.env.TRUSTPOSITIF_EMAIL;
  const password = process.env.TRUSTPOSITIF_PASSWORD;
  if (!email || !password) {
    console.warn("[check-nawala] checker credentials are not configured; using existing checks");
    return {
      results: new Map(),
      auth: "not_configured",
      status: "not_configured",
      outage: false,
    };
  }

  let auth = cachedCheckerSession ? "reused" : "failed";
  try {
    const signal = AbortSignal.timeout(TRUSTPOSITIF_CHECKER_TIMEOUT_MS);
    let session = await getCheckerSession(email, password, signal);
    auth = auth === "reused" ? "reused" : "logged_in";
    let response = await requestChecker(domains, session.cookies, signal);
    if (REJECTED_CHECKER_SESSION_STATUSES.has(response.status)) {
      cachedCheckerSession = null;
      console.info(`[check-nawala] checker session rejected (${response.status}); logging in again`);
      session = await getCheckerSession(email, password, signal);
      auth = "relogged_in";
      response = await requestChecker(domains, session.cookies, signal);
    }
    const data = await readCheckerJson(response, "checker");
    if (data?.response !== 200 || !Array.isArray(data.values)) {
      throw checkerError("checker returned an invalid response", "checker");
    }

    const results = new Map();
    for (const row of data.values) {
      if (typeof row?.Domain !== "string" || typeof row?.Status !== "string") continue;
      const domain = row.Domain.trim().toLowerCase();
      if (!domains.some((requested) => requested.toLowerCase() === domain)) continue;
      const blocked = row.Status.trim().toLowerCase() === "ada";
      results.set(domain, {
        status: blocked ? "blocked" : "safe",
        detail: `TrustPositif checker: ${blocked ? "Blokir" : "Aman"}`,
        listed: blocked,
        dns: false,
      });
    }
    return { results, auth, status: "checked", outage: false };
  } catch (error) {
    console.warn(
      `[check-nawala] checker unavailable; using existing checks: ${String(error.message).slice(0, 120)}`
    );
    const loginFailed = error.checkerStage === "login" || auth === "failed";
    if (loginFailed) auth = "failed";
    return {
      results: new Map(),
      auth,
      status: loginFailed ? "login_failed" : "unavailable",
      outage: error.checkerOutage === true,
    };
  }
}

/* ============================================================
   DETEKSI BLOKIR
   ============================================================ */
function detectBlockFromUdp(resp) {
  if (!resp || resp.error) return null;
  for (const a of resp.answers) {
    if (a.type === "CNAME") {
      const t = a.data.toLowerCase();
      if (t.includes("internetpositif") || t.includes("internetsehatku")) {
        return { detail: "CNAME → " + a.data };
      }
    }
    if (a.type === "A" && BLOCK_IPS.has(a.data)) {
      return { detail: "A → " + a.data + " (IP blokir)" };
    }
  }
  for (const e of resp.edns) {
    const s = e.toLowerCase();
    if (s.includes("trustpositif") || s.includes("komdigi")) {
      return { detail: "EDE: " + e };
    }
  }
  return null;
}

/* ============================================================
   checkOne — exact match + DNS
   ============================================================ */
async function checkOne(domain, tpSet) {
  try {
    const listed = isListedInTrustPositif(domain, tpSet);

    // Kueri DNS multi-ISP
    const udpResults = await Promise.all(
      ISP_RESOLVERS.map(async (r) => {
        const resp = await queryUdpRetry(domain, 1, r.ip);
        return { resolver: r.name, resp };
      })
    );

    let blockHit = null;
    const indiResult = udpResults.find(u => u.resolver === "IndiHome");
    if (indiResult) {
      const b = detectBlockFromUdp(indiResult.resp);
      if (b) blockHit = { ...b, resolver: "IndiHome" };
    }
    if (!blockHit) {
      for (const { resolver, resp } of udpResults) {
        const b = detectBlockFromUdp(resp);
        if (b) { blockHit = { ...b, resolver }; break; }
      }
    }
    const dnsBlocked = !!blockHit;

    if (listed && dnsBlocked) {
      return {
        status: "blocked",
        detail: "Diblokir (" + blockHit.resolver + ": " + blockHit.detail + ")",
        listed: true,
        dns: true,
      };
    }

    if (listed && !dnsBlocked) {
      return {
        status: "listed",
        detail: "Terdaftar TrustPositif · belum diblokir di " + (indiResult?.resolver || "ISP"),
        listed: true,
        dns: false,
      };
    }

    if (!listed && dnsBlocked) {
      return {
        status: "blocked",
        detail: blockHit.resolver + ": " + blockHit.detail,
        listed: false,
        dns: true,
      };
    }

    let someIP = null, someResolver = null;
    for (const { resolver, resp } of udpResults) {
      if (resp.error) continue;
      for (const a of (resp.answers || [])) {
        if (a.type === "A") { someIP = a.data; someResolver = resolver; break; }
      }
      if (someIP) break;
    }

    if (someIP) {
      return { status: "safe", detail: `${someResolver}: A → ${someIP}`, listed: false, dns: false };
    }

    let googleHasA = false, googleIP = null, googleRcode = null;
    try {
      const doh = await queryDoh(domain, 1);
      googleRcode = doh.Status;
      for (const a of (doh.Answer || [])) {
        if (a.type === 1) { googleHasA = true; googleIP = a.data; break; }
      }
    } catch (e) { /* ignore */ }

    if (googleHasA) {
      return { status: "blocked", detail: `Google A → ${googleIP}, ISP tidak menjawab`, listed: false, dns: true };
    }
    if (googleRcode === 3) {
      return { status: "not_found", detail: "Domain tidak ada (NXDOMAIN)", listed: false, dns: false };
    }

    const allTimeout = udpResults.every(u => u.resp.error);
    if (allTimeout) {
      return {
        status: "unknown",
        detail: "Semua ISP timeout & Google tidak memberi A",
        listed: false,
        dns: false,
      };
    }

    return { status: "not_found", detail: "Domain tidak ada (tidak ada A/CNAME)", listed: false, dns: false };
  } catch (e) {
    return { status: "unknown", detail: "Error: " + String(e.message).slice(0, 100), listed: false, dns: false };
  }
}

/* ============================================================
   HANDLER
   ============================================================ */
export const handler = async (event) => {
  if (event.httpMethod === "OPTIONS") {
    return {
      statusCode: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
      },
      body: "",
    };
  }
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: JSON.stringify({ error: "Method not allowed" }) };
  }

  let body;
  try { body = JSON.parse(event.body || "{}"); }
  catch { return { statusCode: 400, body: JSON.stringify({ error: "Invalid JSON" }) }; }

  const domains = Array.isArray(body.domains) ? body.domains.slice(0, 100) : [];

  if (domains.length === 0) {
    await loadTrustPositif();
    return {
      statusCode: 200,
      body: JSON.stringify({
        results: {},
        listLoaded: tpCache.loaded,
        listSize: tpCache.set.size,
        listSources: tpCache.sources,
      }),
    };
  }

  const checker = body.skipChecker === true
    ? {
      results: new Map(),
      auth: "skipped_after_outage",
      status: "skipped_after_outage",
      outage: true,
    }
    : await checkTrustPositifChecker(domains);
  if (body.checkerOnly === true) {
    return {
      statusCode: 200,
      headers: {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
      },
      body: JSON.stringify({
        results: Object.fromEntries(
          domains.flatMap((domain) => {
            const result = checker.results.get(domain.toLowerCase());
            return result ? [[domain, result]] : [];
          })
        ),
        checkerUsed: checker.results.size > 0,
        checkerAuth: checker.auth,
        checkerStatus: checker.status,
        checkerOutage: checker.outage,
      }),
    };
  }

  const checkerResults = checker.results;
  const remainingDomains = domains.filter(
    (domain) => !checkerResults.has(domain.toLowerCase())
  );
  const tpSet = remainingDomains.length > 0 ? await loadTrustPositif() : tpCache.set;

  const results = {};
  for (const domain of domains) {
    const checkerResult = checkerResults.get(domain.toLowerCase());
    if (checkerResult) results[domain] = checkerResult;
  }
  const queue = [...remainingDomains];
  const workers = Array.from({ length: Math.min(10, queue.length) }, async () => {
    while (queue.length) {
      const d = queue.shift();
      results[d] = await checkOne(d, tpSet);
    }
  });
  await Promise.all(workers);

  return {
    statusCode: 200,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
    },
    body: JSON.stringify({
      results,
      checkerUsed: checkerResults.size > 0,
      checkerAuth: checker.auth,
      checkerStatus: checker.status,
      checkerOutage: checker.outage,
      listLoaded: tpCache.loaded,
      listSize: tpCache.set.size,
      listSources: tpCache.sources,
    }),
  };
};
