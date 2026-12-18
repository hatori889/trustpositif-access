
const $ = id => document.getElementById(id);

let stopRequested = false;

function status(message) {
  $("status").textContent = message;
}

function parseProxy(value) {
  const match = value.trim().match(
    /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/
  );

  if (!match) return null;

  const octets = match[1].split(".").map(Number);
  const port = Number(match[2]);

  if (
    !octets.every(n => n >= 0 && n <= 255) ||
    port < 1 || port > 65535
  ) return null;

  return {
    text: value.trim(),
    host: match[1],
    port
  };
}

const wait = ms =>
  new Promise(resolve => setTimeout(resolve, ms));

async function timedFetch(url, options, timeoutMs) {
  const controller = new AbortController();

  const timer = setTimeout(
    () => controller.abort(),
    timeoutMs
  );

  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
      cache: "no-store"
    });
  } finally {
    clearTimeout(timer);
  }
}

async function installProxy(proxy) {
  await chrome.proxy.settings.set({
    value: {
      mode: "fixed_servers",
      rules: {
        singleProxy: {
          scheme: "http",
          host: proxy.host,
          port: proxy.port
        },
        bypassList: ["localhost", "127.0.0.1"]
      }
    },
    scope: "regular"
  });

  await chrome.storage.local.set({
    proxy: proxy.text,
    connected: true
  });

  await wait(900);
}

async function checkOne(proxy) {
  await installProxy(proxy);

  // Tes IP keluar Indonesia
  const ipResponse = await timedFetch(
    "https://ipinfo.io/json",
    {},
    7000
  );

  if (!ipResponse.ok) {
    throw new Error("Pemeriksaan IP HTTP " + ipResponse.status);
  }

  const ipData = await ipResponse.json();

  if ((ipData.country || "").toUpperCase() !== "ID") {
    throw new Error(
      "IP bukan Indonesia (" +
      (ipData.country || "tidak diketahui") + ")"
    );
  }

  // Tes koneksi ke portal TrustPositif.
  // no-cors tidak dapat membaca status HTTP atau isi halaman.
  await timedFetch(
    "https://trustpositif.komdigi.go.id/",
    {
      mode: "no-cors",
      redirect: "follow"
    },
    9000
  );

  return ipData;
}

$("auto").onclick = async () => {

  const proxies = [
    ...new Set(
      $("proxyList").value
        .split(/[\r\n,;]+/)
        .map(parseProxy)
        .filter(Boolean)
        .map(p => p.text)
    )
  ].map(parseProxy);

  if (!proxies.length) {
    status("Masukkan minimal satu proxy valid dengan format IP:PORT.");
    return;
  }

  stopRequested = false;

  $("auto").disabled = true;
  $("stop").disabled = false;
  $("open").disabled = true;
  $("selectedProxy").value = "";

  let passed = false;
  const log = [];

  try {
    for (let i = 0; i < proxies.length; i++) {

      if (stopRequested) break;

      const proxy = proxies[i];

      status(
        `Memeriksa ${i + 1}/${proxies.length}: ${proxy.text}\n` +
        "Tes IP Indonesia dan koneksi portal…\n\n" +
        log.slice(-5).join("\n")
      );

      try {

        const ip = await checkOne(proxy);

        if (stopRequested) break;

        passed = true;

        $("selectedProxy").value = proxy.text;
        $("open").disabled = false;

        log.push(
          `LOLOS: ${proxy.text} | IP ${ip.ip || "-"} | ` +
          `${ip.org || "ISP tidak diketahui"} | Indonesia`
        );

        status(
          "AUTO SELECT BERHASIL ✓\n" +
          log.join("\n") +
          "\n\nProxy terpilih sudah dipasang di Chrome. " +
          "Klik OPEN TRUSTPOSITIF untuk mencoba portal."
        );

        break;

      } catch (error) {

        log.push(
          `GAGAL: ${proxy.text} — ` +
          (error.name === "AbortError"
            ? "timeout"
            : error.message)
        );
      }
    }

    if (!passed) {

      if (stopRequested) {
        status(
          "Pemeriksaan dihentikan.\n" +
          log.join("\n")
        );
      } else {
        status(
          "Tidak ada proxy yang lolos pemeriksaan.\n" +
          log.join("\n") +
          "\n\nCoba daftar lain atau periksa kembali nanti."
        );
      }
    }

  } finally {

    $("auto").disabled = false;
    $("stop").disabled = true;

  }
};

$("stop").onclick = () => {
  stopRequested = true;
  status(
    "Menghentikan pemeriksaan setelah tes yang sedang berjalan selesai…"
  );
};

$("open").onclick = () => {
  chrome.tabs.create({
    url: "https://trustpositif.komdigi.go.id/"
  });
};

$("disconnect").onclick = async () => {

  await chrome.proxy.settings.clear({
    scope: "regular"
  });

  await chrome.storage.local.set({
    connected: false
  });

  $("selectedProxy").value = "";
  $("open").disabled = true;

  status(
    "Proxy Chrome telah diputus. " +
    "Koneksi kembali ke pengaturan normal."
  );
};

chrome.storage.local.get(
  ["proxy", "connected"],
  data => {

    if (data.proxy) {
      $("selectedProxy").value = data.proxy;
    }

    if (data.connected) {
      status(
        "Proxy sebelumnya tersimpan: " +
        data.proxy +
        "\nMasukkan daftar proxy untuk AUTO CHECK, " +
        "atau putuskan proxy."
      );
    }

  }
);
