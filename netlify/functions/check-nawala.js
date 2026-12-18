// Netlify Function: cek domain diblokir via UDP DNS langsung ke IndiHome
// + fallback DoH Google sebagai kontrol
// + cache TrustPositif MULTI FILE dari raw GitHub (alsyundawy/TrustPositif)
// Endpoint: POST /api/check-nawala
// Body: { "domains": ["google.com", "judionline.com", ...] }

import dgram from "node:dgram";
import { randomInt } from "node:crypto";

const INDIHOME_DNS = "118.98.44.10";
const GOOGLE_DOH  = "https://dns.google/resolve";

// IP khas halaman blokir IndiHome / Internet Positif
const BLOCK_IPS = new Set([
  "36.86.63.185",
  "36.86.63.182",
  "103.155.26.2",
  "103.155.26.3",
  "103.155.26.4",
]);

/* ============================================================
   CACHE TRUSTPOSITIF — MULTI FILE DARI RAW GITHUB
   ============================================================ */
const TRUSTPOSITIF_URLS = [
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/doh-onlydomains.txt",
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/gambling-onlydomains.txt",
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/nsfw-onlydomains.txt",
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/fake-onlydomains.txt",
  "https://raw.githubusercontent.com/alsyundawy/TrustPositif/main/anti.piracy-onlydomains.txt",
];
const TP_TTL_MS = 24 * 60 * 60 * 1000; // 24 jam

let tpCache = {
  set: new Set(),
  fetchedAt: 0,
  loaded: false,
  sources: [],
};

async function loadTrustPositif() {
  if (tpCache.loaded && (Date.now() - tpCache.fetchedAt) < TP_TTL_MS) {
    return tpCache.set;
  }
  const all = new Set();
  const okSources = [];
  for (const url of TRUSTPOSITIF_URLS) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(25000) });
      if (!res.ok) continue;
      const text = await res.text();
      for (const line of text.split(/\r?\n/)) {
        const s = line.trim().toLowerCase();
        if (!s || s.startsWith("#") || s.startsWith("!")) continue;
        const clean = s.replace(/^\|\|/, "").replace(/\^.*$/, "").replace(/^\./, "");
        if (clean && clean.includes(".")) all.add(clean);
      }
      okSources.push(url.split("/").pop());
    } catch (e) { /* coba file berikutnya */ }
  }
  tpCache = {
    set: all,
    fetchedAt: Date.now(),
    loaded: okSources.length > 0,
    sources: okSources,
  };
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
   DNS UDP QUERY (manual, tanpa dependensi)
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

/* ============================================================
   DoH GOOGLE (kontrol)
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
   DETEKSI BLOKIR VIA DNS INDIHOME
   ============================================================ */
function detectBlockFromUdp(resp) {
  if (resp.error) return null;
  for (const a of resp.answers) {
    if (a.type === "CNAME") {
      const t = a.data.toLowerCase();
      if (t.includes("internetpositif") || t.includes("internetsehatku")) {
        return { status: "blocked", detail: "CNAME → " + a.data };
      }
    }
    if (a.type === "A" && BLOCK_IPS.has(a.data)) {
      return { status: "blocked", detail: "A → " + a.data + " (IP blokir IndiHome)" };
    }
  }
  for (const e of resp.edns) {
    const s = e.toLowerCase();
    if (s.includes("trustpositif") || s.includes("komdigi")) {
      return { status: "blocked", detail: "EDE: " + e };
    }
  }
  return null;
}

/* ============================================================
   checkOne — 4 KOMBINASI STATUS
   ============================================================ */
async function checkOne(domain, tpSet) {
  try {
    const listed = isListedInTrustPositif(domain, tpSet);

    const udp = await queryUdp(domain, 1, INDIHOME_DNS);
    const blocked = detectBlockFromUdp(udp);
    const dnsBlocked = !!blocked;

    // 1) Listed + DNS blocked → diblokir resmi & aktif
    if (listed && dnsBlocked) {
      return {
        status: "blocked",
        detail: "TrustPositif + " + blocked.detail,
        listed: true,
        dns: true,
      };
    }
    // 2) Listed + DNS tidak blocked → terdaftar, ISP belum terapkan
    if (listed && !dnsBlocked) {
      return {
        status: "listed",
        detail: "Terdaftar TrustPositif · ISP belum terapkan",
        listed: true,
        dns: false,
      };
    }
    // 3) Tidak listed + DNS blocked → diblokir khusus IndiHome
    if (!listed && dnsBlocked) {
      return {
        status: "blocked",
        detail: "Diblokir DNS IndiHome: " + blocked.detail,
        listed: false,
        dns: true,
      };
    }

    // 4) Tidak listed & tidak DNS blocked → cek Google DoH kontrol
    let googleHasA = false, googleIP = null;
    try {
      const doh = await queryDoh(domain, 1);
      for (const a of (doh.Answer || [])) {
        if (a.type === 1) { googleHasA = true; googleIP = a.data; break; }
      }
      if (doh.Comment) {
        const c = JSON.stringify(doh.Comment).toLowerCase();
        if (c.includes("trustpositif") || c.includes("komdigi")) {
          return {
            status: "blocked",
            detail: "EDE(DoH): " + doh.Comment,
            listed: false,
            dns: true,
          };
        }
      }
    } catch (e) { /* ignore */ }

    // IndiHome NXDOMAIN tapi Google punya A → indikasi diblokir
    if (googleHasA && udp && !udp.error && (udp.rcode !== 0 || udp.answers.length === 0)) {
      return {
        status: "blocked",
        detail: `IndiHome NXDOMAIN/NODATA, Google A → ${googleIP}`,
        listed: false,
        dns: true,
      };
    }

    // Ada A record dari IndiHome → aman
    for (const a of (udp.answers || [])) {
      if (a.type === "A") {
        return { status: "safe", detail: "A → " + a.data, listed: false, dns: false };
      }
    }
    for (const a of (udp.answers || [])) {
      if (a.type === "CNAME") {
        return { status: "safe", detail: "CNAME → " + a.data, listed: false, dns: false };
      }
    }

    if (googleHasA) {
      return {
        status: "unknown",
        detail: `IndiHome: ${udp.error || "no A"} · Google A → ${googleIP}`,
        listed: false,
        dns: false,
      };
    }
    return { status: "unknown", detail: "tidak ada A/CNAME record", listed: false, dns: false };
  } catch (e) {
    return {
      status: "error",
      detail: String(e.message).slice(0, 120),
      listed: false,
      dns: false,
    };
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
