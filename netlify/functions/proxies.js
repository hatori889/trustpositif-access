export default async function handler() {
  const endpoint = "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=ipport&format=text&country=ID&timeout=10000";

  try {
    const response = await fetch(endpoint, {
      headers: { "User-Agent": "TrustPositifAccess/1.0" },
      signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) {
      return Response.json(
        { ok: false, error: `Sumber proxy merespons HTTP ${response.status}` },
        { status: 502 }
      );
    }

    const body = await response.text();
    const proxies = [...new Set(
      body.split(/\r?\n/)
        .map(value => value.trim())
        .filter(value => {
          const match = value.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
          if (!match) return false;
          const octets = match[1].split(".").map(Number);
          const port = Number(match[2]);
          return octets.every(octet => octet >= 0 && octet <= 255) && port >= 1 && port <= 65535;
        })
    )].slice(0, 100);

    return Response.json(
      {
        ok: true,
        proxies,
        count: proxies.length,
        source: "ProxyScrape public list",
        note: "Public proxies are untrusted and may be unstable."
      },
      { headers: { "Cache-Control": "public, max-age=60" } }
    );
  } catch (error) {
    return Response.json(
      { ok: false, error: "Tidak dapat mengambil daftar proxy: " + String(error).slice(0, 180) },
      { status: 502 }
    );
  }
}
