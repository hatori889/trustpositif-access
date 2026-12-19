// Netlify Function: cek domain diblokir via UDP DNS multi-ISP Indonesia
// + cache TrustPositif dari GitHub raw repo Anda (parts/trustpositif-partXX.txt.gz)
// + konservatif: jika listed + IndiHome timeout → blocked (seperti Toolnesia)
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

  // 1) Baca part00.txt.gz, part01.txt.gz, ... sampai 404
  for (let i = 0; i <= 60; i++) {
    const num = String(i).padStart(2, "0");
    const url = `${GITHUB_PART_BASE}${num}.txt.gz`;
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(60000) });
      if (!res.ok) break;
      const buf = new Uint8Array(await res.arrayBuffer());
      let text;
      try {
        text = gunzipSync(buf).toString("utf8");
      } catch (e) {
        text = Buffer.from(buf).toString("utf8");
      }
      const before = all.size;
      parseDomainList(text, all);
      okSources.push(`part${num} (+${all.size - before})`);
    } catch (e) {
      break;
    }
  }

  // 2) Fallback 5 file alsyundawy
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

function isListedInTrustPositif(domain, set) {
  if (!set || set.size === 0) return false;
  const parts = domain.split(".");
  for (let i = 0; i < parts.length - 1; i++) {
    const candidate = parts.slice(i).join(".");
    if (set.has(candidate)) return true;
  }
  return false;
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

function queryUdp(domain, type, resolver, timeout = 3500) {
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

async function queryUdpRetry(domain, type, resolver, timeout = 3500, retries = 1) {
  let last = null;
  for (let i = 0; i <= retries; i++) {
    last = await queryUdp(domain, type, resolver, timeout);
    if (!last.error) return last;
    if (i < retries) await new Promise(r => setTimeout(r, 250));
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
    signal: AbortSignal.timeout(3500),
  });
  if (!res.ok) throw new Error("DoH HTTP " + res.status);
  return await res.json();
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
   checkOne — KONSERVATIF: listed + IndiHome timeout → blocked
   ============================================================ */
async function checkOne(domain, tpSet) {
  try {
    const listed = isListedInTrustPositif(domain, tpSet);

    const udpResults = await Promise.all(
      ISP_RESOLVERS.map(async (r) => {
        const resp = await queryUdp(domain, 1, r.ip);
        return { resolver: r.name, resp };
      })
    );

    // 1) Cari blokir dari resolver mana pun (prioritas IndiHome)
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

    if (dnsBlocked) {
      const detail = listed
        ? `${blockHit.resolver}: ${blockHit.detail} + TrustPositif`
        : `${blockHit.resolver}: ${blockHit.detail}`;
      return { status: "blocked", detail, listed: !!listed, dns: true };
    }

    // 2) Jika LISTED → cek apakah IndiHome timeout
    if (listed) {
      const indiResp = indiResult ? indiResult.resp : null;
      const indiTimeout = indiResp && indiResp.error;

      // Jika IndiHome timeout → anggap diblokir (konservatif, seperti Toolnesia)
      if (indiTimeout) {
        return {
          status: "blocked",
          detail: "Terdaftar TrustPositif · IndiHome timeout (dianggap diblokir)",
          listed: true,
          dns: true,
        };
      }

      // IndiHome menjawab — cek apakah semua ISP tidak memberi A normal
      let someIP = null, someResolver = null;
      for (const { resolver, resp } of udpResults) {
        if (resp.error) continue;
        for (const a of (resp.answers || [])) {
          if (a.type === "A") { someIP = a.data; someResolver = resolver; break; }
        }
        if (someIP) break;
      }

      // Jika tidak ada ISP yang kasih A → juga kemungkinan diblokir
      if (!someIP) {
        return {
          status: "blocked",
          detail: "Terdaftar TrustPositif · tidak ada ISP yang memberi A",
          listed: true,
          dns: true,
        };
      }

      return {
        status: "listed",
        detail: `Terdaftar TrustPositif · ${someResolver} A → ${someIP}`,
        listed: true,
        dns: false,
      };
    }

    // 3) Tidak listed & tidak blocked → cek DNS normal
    let someIP = null, someResolver = null;
    for (const { resolver, resp } of udpResults) {
      if (resp.error) continue;
      for (const a of (resp.answers || [])) {
        if (a.type === "A") { someIP = a.data; someResolver = resolver; break; }
      }
      if (someIP) break;
    }

    let googleHasA = false, googleIP = null, googleRcode = null;
    try {
      const doh = await queryDoh(domain, 1);
      googleRcode = doh.Status;
      for (const a of (doh.Answer || [])) {
        if (a.type === 1) { googleHasA = true; googleIP = a.data; break; }
      }
    } catch (e) { /* ignore */ }

    if (someIP) {
      return { status: "safe", detail: `${someResolver}: A → ${someIP}`, listed: false, dns: false };
    }
    if (googleHasA) {
      return { status: "blocked", detail: `Google A → ${googleIP}, ISP tidak menjawab`, listed: false, dns: true };
    }
    if (googleRcode === 3) {
      return { status: "not_found", detail: "Domain tidak ada (NXDOMAIN)", listed: false, dns: false };
    }
    return { status: "not_found", detail: "Domain tidak ada (tidak ada A/CNAME)", listed: false, dns: false };
  } catch (e) {
    return { status: "error", detail: String(e.message).slice(0, 120), listed: false, dns: false };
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

  const tpSet = await loadTrustPositif();

  const results = {};
  const queue = [...domains];
  const workers = Array.from({ length: Math.min(20, queue.length) }, async () => {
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
      listLoaded: tpCache.loaded,
      listSize: tpCache.set.size,
      listSources: tpCache.sources,
    }),
  };
};
