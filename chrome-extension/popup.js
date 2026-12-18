const $ = id => document.getElementById(id);
let candidates = [];
let stopRequested = false;
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
function say(text) { $('status').textContent = text; }
function parseProxy(value) {
  const m = String(value).trim().match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
  if (!m) return null;
  const octets = m[1].split('.').map(Number), port = Number(m[2]);
  if (!octets.every(n => n >= 0 && n <= 255) || port < 1 || port > 65535) return null;
  return { text: `${m[1]}:${port}`, host: m[1], port };
}
async function fetchWithTimeout(url, options = {}, ms = 9000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  try { return await fetch(url, { ...options, signal: controller.signal, cache: 'no-store' }); }
  finally { clearTimeout(timer); }
}
async function getProxyList() {
  const site = $('siteUrl').value.trim().replace(/\/$/, '');
  if (!/^https:\/\//i.test(site)) throw new Error('Masukkan URL website Netlify lengkap, contoh https://nama-situs.netlify.app');
  await chrome.storage.local.set({ netlifySite: site });
  const endpoint = `${site}/.netlify/functions/proxies`;
  const response = await fetchWithTimeout(endpoint, {}, 18000);
  if (!response.ok) throw new Error(`Netlify Function HTTP ${response.status}`);
  const data = await response.json();
  if (!data.ok || !Array.isArray(data.proxies)) throw new Error(data.error || 'Format daftar proxy tidak valid');
  candidates = [...new Set(data.proxies.map(parseProxy).filter(Boolean).map(p => p.text))].map(parseProxy);
  $('count').textContent = candidates.length;
  $('source').textContent = `${data.source || 'Sumber proxy'} • ${data.fetchedAt ? new Date(data.fetchedAt).toLocaleString() : ''}`;
  return candidates;
}
async function installProxy(proxy) {
  await chrome.proxy.settings.set({
    value: { mode: 'fixed_servers', rules: { singleProxy: { scheme: 'http', host: proxy.host, port: proxy.port }, bypassList: ['localhost', '127.0.0.1'] } },
    scope: 'regular'
  });
  await chrome.storage.local.set({ proxy: proxy.text, connected: true });
  await pause(1000);
}
async function testCandidate(proxy) {
  await installProxy(proxy);
  // Tes identitas IP keluar. Respons ini harus terbaca oleh extension.
  const ipResponse = await fetchWithTimeout('https://ipinfo.io/json', {}, 8000);
  if (!ipResponse.ok) throw new Error(`IP check HTTP ${ipResponse.status}`);
  const ip = await ipResponse.json();
  if (String(ip.country || '').toUpperCase() !== 'ID') throw new Error(`IP keluar bukan Indonesia (${ip.country || 'tidak diketahui'})`);
  // no-cors hanya menguji apakah request jaringan selesai; tidak membuktikan HTTP 200 atau halaman dapat digunakan.
  await fetchWithTimeout('https://trustpositif.komdigi.go.id/', { mode: 'no-cors', redirect: 'follow' }, 10000);
  return ip;
}
$('fetch').addEventListener('click', async () => {
  $('fetch').disabled = true; $('auto').disabled = true;
  say('Mengambil daftar kandidat proxy dari Netlify…');
  try {
    const list = await getProxyList();
    say(list.length ? `Berhasil mengambil ${list.length} kandidat. Klik AUTO CHECK ALL & SELECT untuk memeriksa satu per satu.` : 'Sumber tidak mengembalikan kandidat proxy. Coba lagi nanti.');
  } catch (e) { say(`Gagal mengambil daftar: ${e.message}`); }
  finally { $('fetch').disabled = false; $('auto').disabled = false; }
});
$('auto').addEventListener('click', async () => {
  $('auto').disabled = true; $('fetch').disabled = true; $('stop').disabled = false; $('open').disabled = true; $('selected').value = '';
  stopRequested = false;
  const log = [];
  try {
    if (!candidates.length) await getProxyList();
    if (!candidates.length) throw new Error('Tidak ada kandidat proxy dari sumber.');
    let selected = false;
    for (let i = 0; i < candidates.length; i++) {
      if (stopRequested) break;
      const proxy = candidates[i];
      say(`Memeriksa ${i + 1}/${candidates.length}: ${proxy.text}\nTes IP Indonesia dan koneksi jaringan portal…\n\n${log.slice(-7).join('\n')}`);
      try {
        const ip = await testCandidate(proxy);
        if (stopRequested) break;
        selected = true;
        $('selected').value = proxy.text;
        $('open').disabled = false;
        log.push(`KANDIDAT LOLOS: ${proxy.text} | IP ${ip.ip || '-'} | ${ip.org || 'ISP tidak diketahui'} | ID`);
        say(`${log.join('\n')}\n\nKandidat pertama yang lolos telah dipasang di Chrome. Klik BUKA PORTAL TRUSTPOSITIF dan pastikan halaman benar-benar terbuka. Status ini bukan jaminan portal menerima koneksi.`);
        break;
      } catch (e) {
        log.push(`GAGAL ${proxy.text}: ${e.name === 'AbortError' ? 'timeout' : e.message}`);
      }
    }
    if (!selected) say((stopRequested ? 'Pemeriksaan dihentikan.' : 'Tidak ada kandidat yang lolos.') + '\n' + log.join('\n'));
  } catch (e) { say(`Pemeriksaan gagal: ${e.message}`); }
  finally { $('auto').disabled = false; $('fetch').disabled = false; $('stop').disabled = true; }
});
$('stop').addEventListener('click', () => { stopRequested = true; say('Permintaan berhenti diterima. Menunggu tes yang sedang berjalan selesai…'); });
$('open').addEventListener('click', () => chrome.tabs.create({ url: 'https://trustpositif.komdigi.go.id/' }));
$('disconnect').addEventListener('click', async () => {
  await chrome.proxy.settings.clear({ scope: 'regular' });
  await chrome.storage.local.set({ connected: false });
  $('selected').value = ''; $('open').disabled = true;
  say('Proxy Chrome diputus. Pengaturan proxy kembali ke konfigurasi normal.');
});
chrome.storage.local.get(['proxy', 'connected', 'netlifySite'], data => {
  if (data.netlifySite) $('siteUrl').value = data.netlifySite;
  if (data.proxy) $('selected').value = data.proxy;
  if (data.connected) say(`Proxy tersimpan: ${data.proxy}\nKlik PUTUSKAN PROXY untuk menonaktifkannya, atau ambil daftar baru untuk pemeriksaan.`);
});
