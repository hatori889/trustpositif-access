// Mengambil kandidat proxy HTTP Indonesia dari ProxyScrape.
// Daftar publik dapat berubah, kosong, lambat, atau tidak tepercaya.
function validProxy(value) {
  const m = String(value).trim().match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
  if (!m) return false;
  const octets = m[1].split('.').map(Number);
  const port = Number(m[2]);
  return octets.every(n => n >= 0 && n <= 255) && port >= 1 && port <= 65535;
}

export default async function handler() {
  const endpoint = 'https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=ipport&format=text&country=ID&timeout=10000';
  try {
    const response = await fetch(endpoint, { signal: AbortSignal.timeout(15000) });
    if (!response.ok) throw new Error(`Sumber proxy HTTP ${response.status}`);
    const body = await response.text();
    const proxies = [...new Set(body.split(/\r?\n/).map(s => s.trim()).filter(validProxy))].slice(0, 150);
    return Response.json({
      ok: true,
      count: proxies.length,
      proxies,
      source: 'ProxyScrape (kandidat HTTP Indonesia)',
      fetchedAt: new Date().toISOString(),
      note: 'Kandidat belum tentu aktif, benar-benar berada di Indonesia, atau dapat membuka portal tujuan.'
    }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (error) {
    return Response.json({ ok: false, error: String(error.message || error) }, { status: 502, headers: { 'Cache-Control': 'no-store' } });
  }
}
