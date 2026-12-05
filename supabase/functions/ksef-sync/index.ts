// Edge-функция ksef-sync: читает закупочные фактуры фирмы из KSeF (API 2.0) и сверяет их с документами водителей.
// Секреты Supabase: KSEF_TOKEN (токен KSeF), KSEF_NIP (NIP фирмы). Необязательный: KSEF_ENV = prod (по умолчанию) | demo | test.
// Доступ: только владелец (вошедший как admin) или service role. «Verify JWT» для функции выключить: проверка ниже в коде.
import { createClient } from "npm:@supabase/supabase-js@2";

const BASES: Record<string, string> = {
  prod: "https://api.ksef.mf.gov.pl/v2",
  demo: "https://api-demo.ksef.mf.gov.pl/v2",
  test: "https://api-test.ksef.mf.gov.pl/v2",
};
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Content-Type": "application/json",
};
const json = (o: unknown, s = 200) => new Response(JSON.stringify(o), { status: s, headers: CORS });

// --- минимальный разбор DER: достаём SubjectPublicKeyInfo из сертификата X.509
function tlv(b: Uint8Array, p: number) {
  const tag = b[p]; let l = b[p + 1], h = 2;
  if (l & 0x80) { const n = l & 0x7f; l = 0; for (let i = 0; i < n; i++) l = l * 256 + b[p + 2 + i]; h = 2 + n; }
  return { tag, start: p + h, end: p + h + l, whole: [p, p + h + l] as [number, number] };
}
function spkiFromCert(der: Uint8Array): Uint8Array {
  const cert = tlv(der, 0);
  const tbs = tlv(der, cert.start);
  let p = tbs.start;
  const first = tlv(der, p);
  if (first.tag === 0xa0) p = first.end;       // version
  for (let i = 0; i < 5; i++) p = tlv(der, p).end; // serial, sigAlg, issuer, validity, subject
  const [s, e] = tlv(der, p).whole;
  return der.slice(s, e);
}
const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const toB64 = (u: Uint8Array) => { let s = ""; for (const x of u) s += String.fromCharCode(x); return btoa(s); };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function api(base: string, path: string, opts: { method?: string; token?: string; body?: unknown } = {}) {
  const r = await fetch(base + path, {
    method: opts.method || (opts.body ? "POST" : "GET"),
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      ...(opts.token ? { Authorization: "Bearer " + opts.token } : {}),
    },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const text = await r.text();
  let data: any = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) throw new Error(`KSeF ${opts.method || "GET"} ${path}: HTTP ${r.status} ${typeof data === "string" ? data : JSON.stringify(data)}`.slice(0, 600));
  return data;
}

async function ksefAccessToken(base: string, nip: string, ksefToken: string): Promise<string> {
  // 1. открытый ключ KSeF для шифрования токена
  const certs = await api(base, "/security/public-key-certificates");
  const c = (Array.isArray(certs) ? certs : []).find((x: any) => (x.usage || []).includes("KsefTokenEncryption"));
  if (!c) throw new Error("KSeF: не найден сертификат KsefTokenEncryption");
  const spki = spkiFromCert(b64(c.certificate));
  const pub = await crypto.subtle.importKey("spki", spki, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  // 2. challenge
  const ch = await api(base, "/auth/challenge", { method: "POST", body: {} });
  const ts = ch.timestampMs ?? Date.parse(ch.timestamp);
  // 3. токен|время, шифрование RSA-OAEP SHA-256
  const enc = toB64(new Uint8Array(await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, new TextEncoder().encode(`${ksefToken}|${ts}`))));
  // 4. вход
  const st = await api(base, "/auth/ksef-token", {
    method: "POST",
    body: { challenge: ch.challenge, contextIdentifier: { type: "Nip", value: nip }, encryptedToken: enc },
  });
  const authTok = st.authenticationToken.token;
  // 5. ждём завершения входа
  for (let i = 0; i < 20; i++) {
    const s = await api(base, `/auth/${st.referenceNumber}`, { token: authTok });
    const code = s?.status?.code;
    if (code === 200) break;
    if (code && code >= 400) throw new Error("KSeF: вход отклонён: " + JSON.stringify(s.status));
    await sleep(1000);
  }
  // 6. обмен на access token
  const rd = await api(base, "/auth/token/redeem", { method: "POST", token: authTok, body: {} });
  return rd.accessToken.token;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  const SU = Deno.env.get("SUPABASE_URL")!, SRK = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const sb = createClient(SU, SRK, { auth: { persistSession: false } });

  // --- доступ: service role или владелец
  const bearer = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  // ежедневный автозапуск: секретный заголовок x-cron-secret (секрет KSEF_CRON_SECRET)
  const cron = Deno.env.get("KSEF_CRON_SECRET") || "";
  let allowed = bearer === SRK || (cron.length >= 24 && req.headers.get("x-cron-secret") === cron);
  if (!allowed && bearer && bearer !== SRK) {
    const { data } = await sb.auth.getUser(bearer);
    if (data?.user) {
      const { data: a } = await sb.from("admins").select("user_id").eq("user_id", data.user.id).maybeSingle();
      allowed = !!a;
    }
  }
  if (!allowed) return json({ error: "forbidden" }, 403);

  const env = Deno.env.get("KSEF_ENV") || "prod";
  const base = BASES[env] || BASES.prod;
  let days = 45;
  try { const b = await req.json(); if (b?.days) days = Math.min(Math.max(+b.days, 1), 85); } catch { /* пустое тело */ }

  const log = async (status: string, message: string, fetched = 0, matched = 0) => {
    await sb.from("ksef_sync_log").insert({ env, fetched, matched, status, message: message.slice(0, 900) });
  };

  try {
    const nip = (Deno.env.get("KSEF_NIP") || "").replace(/\D/g, "");
    const tok = (Deno.env.get("KSEF_TOKEN") || "").trim();
    if (nip.length !== 10 || !tok) throw new Error("Не заданы секреты KSEF_NIP (10 цифр) и KSEF_TOKEN");
    const access = await ksefAccessToken(base, nip, tok);

    const to = new Date(), from = new Date(Date.now() - days * 864e5);
    const rows: any[] = [];
    let offset = 0, more = true, pages = 0;
    while (more && pages < 40) {
      const r = await api(base, `/invoices/query/metadata?sortOrder=Asc&pageOffset=${offset}&pageSize=100`, {
        token: access,
        body: { subjectType: "Subject2", dateRange: { dateType: "PermanentStorage", from: from.toISOString(), to: to.toISOString() } },
      });
      for (const i of r.invoices || []) {
        const sellerNip = String(i.seller?.nip ?? i.sellerNip ?? "").replace(/\D/g, "");
        rows.push({
          ksef_number: i.ksefNumber,
          invoice_number: i.invoiceNumber ?? null,
          issue_date: i.issueDate ? String(i.issueDate).slice(0, 10) : null,
          seller_nip: sellerNip || null,
          seller_name: i.seller?.name ?? i.sellerName ?? null,
          buyer_nip: String(i.buyer?.identifier?.value ?? i.buyerNip ?? "").replace(/\D/g, "") || null,
          gross_amount: i.grossAmount ?? null,
          currency: i.currency ?? null,
        });
      }
      more = !!r.hasMore; offset++; pages++;
      if (more) await sleep(300);
    }
    for (let k = 0; k < rows.length; k += 200) {
      const { error } = await sb.from("ksef_invoices").upsert(rows.slice(k, k + 200), { onConflict: "ksef_number" });
      if (error) throw new Error("Запись в базу: " + error.message);
    }
    const { data: matched, error: me } = await sb.rpc("ksef_match");
    if (me) throw new Error("Сверка: " + me.message);
    await log("ok", `Период ${days} дн.`, rows.length, matched ?? 0);
    return json({ ok: true, env, fetched: rows.length, matched: matched ?? 0 });
  } catch (e) {
    const m = String((e as Error).message || e);
    await log("error", m);
    return json({ ok: false, env, error: m }, 500);
  }
});
