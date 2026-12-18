<?php
/**
 * Cek Nawala / TrustPositif via kueri DNS langsung.
 * Endpoint: POST /cek-nawala.php?resolver=118.98.44.10
 * Body: { "domains": ["google.com", "judionline.com", ...] }
 * Response: { "results": { "google.com": {"status":"safe","detail":"..."}, ... } }
 */

header('Content-Type: application/json; charset=utf-8');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']); exit;
}

$resolver = $_GET['resolver'] ?? '118.98.44.10';
// validasi resolver: hanya IP
if (!filter_var($resolver, FILTER_VALIDATE_IP)) {
    $resolver = '118.98.44.10';
}

$body = json_decode(file_get_contents('php://input'), true);
$domains = $body['domains'] ?? [];
if (!is_array($domains) || count($domains) === 0) {
    echo json_encode(['results' => []]); exit;
}

/**
 * Kueri DNS tipe A ke resolver tertentu, kembalikan array jawaban.
 * Pakai fungsi bawaan PHP (dns_get_record) dengan nameserver kustom.
 */
function queryDns($domain, $resolver) {
    $answers = [];
    // dns_get_record tidak mendukung nameserver kustom sebelum PHP 8.
    // Solusi: pakai dig / nslookup jika tersedia, atau fsockopen UDP DNS manual.
    // Di sini kita pakai fsockopen UDP query DNS manual (portable, tanpa dependensi).
    $q = buildDnsQuery($domain, 1 /* A */);
    $sock = @stream_socket_client("udp://{$resolver}:53", $errno, $errstr, 2);
    if (!$sock) return ['error' => "connect: $errstr"];
    stream_set_timeout($sock, 3);
    fwrite($sock, $q);
    $resp = fread($sock, 512);
    fclose($sock);
    if ($resp === false || strlen($resp) < 12) return ['error' => 'no response'];
    return parseDnsResponse($resp);
}

function buildDnsQuery($domain, $type) {
    $id = random_int(0, 65535);
    $flags = 0x0100; // RD=1
    $header = pack('nnnnnn', $id, $flags, 1, 0, 0, 0);
    $qname = '';
    foreach (explode('.', $domain) as $label) {
        $qname .= chr(strlen($label)) . $label;
    }
    $qname .= "\0";
    $question = $qname . pack('nn', $type, 1); // QTYPE, QCLASS=IN
    return $header . $question;
}

function parseDnsResponse($resp) {
    $id = unpack('n', substr($resp, 0, 2))[1];
    $flags = unpack('n', substr($resp, 2, 2))[1];
    $qdcount = unpack('n', substr($resp, 4, 2))[1];
    $ancount = unpack('n', substr($resp, 6, 2))[1];
    $nscount = unpack('n', substr($resp, 8, 2))[1];
    $arcount = unpack('n', substr($resp, 10, 2))[1];

    $rcode = $flags & 0x0F;
    if ($rcode !== 0) return ['rcode' => $rcode, 'answers' => [], 'edns' => []];

    $offset = 12;
    // lewati question
    for ($i = 0; $i < $qdcount; $i++) {
        $offset = skipName($resp, $offset);
        $offset += 4;
    }

    $answers = [];
    for ($i = 0; $i < $ancount; $i++) {
        $offset = skipName($resp, $offset);
        $type = unpack('n', substr($resp, $offset, 2))[1];
        $class = unpack('n', substr($resp, $offset + 2, 2))[1];
        $ttl = unpack('N', substr($resp, $offset + 4, 4))[1];
        $rdlen = unpack('n', substr($resp, $offset + 8, 2))[1];
        $rdataOffset = $offset + 10;
        $rdata = substr($resp, $rdataOffset, $rdlen);

        if ($type === 1 && $rdlen === 4) { // A
            $answers[] = ['type' => 'A', 'ip' => inet_ntop($rdata), 'ttl' => $ttl];
        } elseif ($type === 5) { // CNAME
            $answers[] = ['type' => 'CNAME', 'target' => readName($resp, $rdataOffset)];
        } elseif ($type === 15) { // MX
            $answers[] = ['type' => 'MX', 'pref' => unpack('n', substr($rdata, 0, 2))[1],
                          'host' => readName($resp, $rdataOffset + 2)];
        }
        $offset = $rdataOffset + $rdlen;
    }

    // authority & additional (untuk EDE)
    $edns = [];
    for ($i = 0; $i < $nscount; $i++) { $offset = skipName($resp, $offset); $offset += 10 + unpack('n', substr($resp, $offset + 8, 2))[1]; }
    for ($i = 0; $i < $arcount; $i++) {
        $offset = skipName($resp, $offset);
        $type = unpack('n', substr($resp, $offset, 2))[1];
        $rdlen = unpack('n', substr($resp, $offset + 8, 2))[1];
        $rdataOffset = $offset + 10;
        if ($type === 41 && $rdlen > 4) { // OPT / EDNS
            $optRdata = substr($resp, $rdataOffset + 4, $rdlen - 4);
            $p = 0;
            while ($p + 4 <= strlen($optRdata)) {
                $optCode = unpack('n', substr($optRdata, $p, 2))[1];
                $optLen = unpack('n', substr($optRdata, $p + 2, 2))[1];
                $optVal = substr($optRdata, $p + 4, $optLen);
                if ($opt
