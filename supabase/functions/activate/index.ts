// Edge function "activate": вход по телефону + одноразовому коду.
// Deploy с выключенной опцией "Verify JWT" (вызывается до входа).
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
};
const out = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const { phone, code } = await req.json();
    const url = Deno.env.get("SUPABASE_URL")!;
    const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
    const anon = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!, { auth: { persistSession: false } });

    const c = await admin.rpc("consume_code", { p_phone: String(phone || ""), p_code: String(code || "") });
    if (c.error || !c.data?.ok) return out({ error: "bad_code" }, 400);
    const { driver_id, phone: ph } = c.data;
    let uid: string | null = c.data.user_id;

    if (!uid) {
      const cr = await admin.auth.admin.createUser({ phone: ph, phone_confirm: true });
      if (cr.error || !cr.data.user) return out({ error: "fail" }, 500);
      uid = cr.data.user.id;
    }
    const pw = crypto.randomUUID() + crypto.randomUUID();
    const up = await admin.auth.admin.updateUserById(uid!, { password: pw, phone: ph, phone_confirm: true }); // номер мог смениться
    if (up.error) return out({ error: "fail" }, 500);
    const f = await admin.rpc("finish_activation", { p_driver: driver_id, p_user: uid });
    if (f.error) return out({ error: "fail" }, 500);

    const s = await anon.auth.signInWithPassword({ phone: ph, password: pw });
    if (s.error || !s.data.session) return out({ error: "fail" }, 500);
    return out({ access_token: s.data.session.access_token, refresh_token: s.data.session.refresh_token });
  } catch (_e) {
    return out({ error: "fail" }, 500);
  }
});
