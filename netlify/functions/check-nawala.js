// Netlify Function: cek domain diblokir via DoH (Google + Cloudflare)
// Endpoint: POST /api/check-nawala
// Body: { "domains": ["google.com", "judionline.com", ...], "isp": "IndiHome" }

// Resolver DoH per ISP Indonesia.
// Catatan: DoH hanya tersedia untuk resolver publik (Google, Cloudflare, Quad9, dll).
// DNS IndiHome (118.98.44.10) TIDAK menyediakan DoH, jadi kita pakai DoH Google
// sebagai kontrol + daftar TrustPositif tidak bisa diakses langsung dari sini.
// Solusi: cek IP/CNAME umum pemblokiran Indonesia + DoH Google.

const DOH_GOOGLE = "https://dns.google/resolve";
const DOH_CLOUDFLARE = "https://cloudflare-dns.com/dns-query";

// IP khas halaman blokir Indonesia (IndiHome / Internet Positif)
const BLOCK_IPS = new Set([
  "36.86.63.185",
  "36.86.63.182",
  "103.155.26.2",
  "103.155.26.3",
  "103.155.26.4",
]);

async function queryDoh(domain, type, dohUrl) {
  const url = `${dohUrl}?name=${encodeURIComponent(domain)}&type=${type}`;
  const res = await fetch(url, {
    headers: { "Accept": "application/dns-json" },
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(`DoH HTTP ${res.status}`);
  return await res.json();
}

async function checkOne(domain) {
  try {
    // 1) Cek A record via Google DoH
    const aRes = await queryDoh(domain, "A", DOH_GOOGLE);
    const answers = (aRes.Answer || []);

    // Deteksi IP blokir
    for (const ans of answers) {
      if (ans.type === 1 && BLOCK_IPS.has(ans.data)) {
        return { status: "blocked", detail: `A → ${ans.data} (IP blokir Indonesia)` };
      }
      if (ans.type === 5) {
        const target = String(ans.data).toLowerCase();
        if (target.includes("internetpositif") || target.includes("internetsehatku")) {
          return { status: "blocked", detail: `CNAME → ${ans.data}` };
        }
      }
    }

    // 2) Cek EDE (Extended DNS Error) — jika ada di Authority/Additional
    // DoH JSON tidak selalu menyertakan EDE, tapi kita cek komentar
    if (aRes.Comment) {
      const c = JSON.stringify(aRes.Comment).toLowerCase();
      if (c.includes("trustpositif") || c.includes("komdigi")) {
        return { status: "blocked", detail: `EDE: ${aRes.Comment}` };
      }
    }

    // 3) Ada A record normal → aman
    for (const ans of answers) {
      if (ans.type === 1) {
        return { status: "safe", detail: `A → ${ans.data}` };
      }
    }

    // 4) Tidak ada A record — coba CNAME
    for (const ans of answers) {
      if (ans.type === 5) {
        return { status: "safe", detail: `CNAME → ${ans.data}` };
      }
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

  const domains = Array.isArray(body.domains) ? body.domains : [];
  if (domains.length === 0) {
    return { statusCode: 200, body: JSON.stringify({ results: {} }) };
  }

  // Netlify Function timeout default 10s (bisa di-set 26s di netlify.toml).
  // Batasi batch agar aman.
  const limited = domains.slice(0, 100);

  // Paralel dengan batas 20 bersamaan
  const results = {};
  const queue = [...limited];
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
