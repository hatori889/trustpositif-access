// Netlify Function: cek domain diblokir via UDP DNS langsung ke IndiHome
// + fallback DoH Google sebagai kontrol.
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
   DNS UDP QUERY (manual, tanpa dependensi)
   ============================================================ */
function buildDnsQuery(domain, type = 1) {
  const id = randomInt(0, 65535);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);   // RD=1
  header.writeUInt16BE(1, 4);        // QDCOUNT=1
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
   DoH Google (kontrol)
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
   Deteksi blokir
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
  for (const a of resp.answers) {
    if (a.type === "A") return { status: "safe", detail: "A → " + a.data };
  }
  for (const a of resp.answers) {
    if (a.type === "CNAME") return { status: "safe", detail: "CNAME → " + a.data };
  }
  return null;
}

async function checkOne(domain) {
  try {
    // 1) Kueri IndiHome (UDP)
    const udp = await queryUdp(domain, 1, INDIHOME_DNS);
    const blocked = detectBlockFromUdp(udp);
    if (blocked) return blocked;

    // 2) Jika IndiHome tidak menjawab / NXDOMAIN / NODATA, cek Google DoH
    let googleHasA = false;
    let googleIP = null;
    try {
      const doh = await queryDoh(domain, 1);
      for (const a of (doh.Answer || [])) {
        if (a.type === 1) { googleHasA = true; googleIP = a.data; break; }
      }
      if (doh.Comment) {
        const c = JSON.stringify(doh.Comment).toLowerCase();
        if (c.includes("trustpositif") || c.includes("komdigi")) {
          return { status: "blocked", detail: "EDE(DoH): " + doh.Comment };
        }
      }
    } catch(e) { /* ignore */ }

    // 3) IndiHome NXDOMAIN/NODATA tapi Google punya A → indikasi diblokir di IndiHome
    if (googleHasA && udp && !udp.error && (udp.rcode !== 0 || udp.answers.length === 0)) {
      return { status: "blocked",
               detail: `IndiHome NXDOMAIN/NODATA, Google A → ${googleIP}` };
    }

    // 4) Ada A record dari IndiHome
    for (const a of (udp.answers || [])) {
      if (a.type === "A") return { status: "safe", detail: "A → " + a.data };
    }

    // 5) Fallback: Google punya A tapi IndiHome tidak → unknown
    if (googleHasA) {
      return { status: "unknown",
               detail: `IndiHome: ${udp.error || "no A"} · Google A → ${googleIP}` };
    }

    return { status: "unknown", detail: "tidak ada A/CNAME record" };
  } catch (e) {
    return { status: "error", detail: String(e.message).slice(0, 120) };
  }
}

export const handler = async (event) => {
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: JSON.stringify({ error: "Method not allowed" }) };
  }
  let body;
  try { body = JSON.parse(event.body || "{}"); }
  catch { return { statusCode: 400, body: JSON.stringify({ error: "Invalid JSON" }) }; }

  const domains = Array.isArray(body.domains) ? body.domains.slice(0, 100) : [];
  if (domains.length === 0) {
    return { statusCode: 200, body: JSON.stringify({ results: {} }) };
  }

  const results = {};
  const queue = [...domains];
  const workers = Array.from({ length: Math.min(20, queue.length) }, async () => {
    while (queue.length) {
      const d = queue.shift();
      results[d] = await checkOne(d);
    }
  });
  await Promise.all(workers);

  return {
    statusCode: 200,
    headers: {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": "*",
    },
    body: JSON.stringify({ results }),
  };
};
