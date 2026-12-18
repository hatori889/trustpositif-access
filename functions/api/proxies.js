export async function onRequest() {
  const endpoint = "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=ipport&format=text&country=ID&timeout=10000";
  try {
    const response = await fetch(endpoint, {
      headers: { "User-Agent": "TrustPositifAccess/1.0" },
      cf: { cacheTtl: 60, cacheEverything: true }
    });
    if (!response.ok) return Response.json({ok:false,error:`Sumber proxy merespons HTTP ${response.status}`},{status:502});
    const body = await response.text();
    const proxies = [...new Set(body.split(/\r?\n/).map(x=>x.trim()).filter(x=>/^\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}$/.test(x)))].slice(0,100);
    return Response.json({ok:true,proxies,count:proxies.length,source:"ProxyScrape public list",note:"Public proxies are untrusted and may be unstable."},{headers:{"Cache-Control":"public, max-age=60"}});
  } catch (e) {
    return Response.json({ok:false,error:"Tidak dapat mengambil daftar proxy: "+String(e).slice(0,180)},{status:502});
  }
}
