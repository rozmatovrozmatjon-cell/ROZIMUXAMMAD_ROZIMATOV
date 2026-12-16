// Ro'zTube backend (Cloudflare Worker)
// - /api/videos        : videolar ro'yxati (KV)
// - /api/upload        : admin video yuklaydi (R2 + KV)
// - /api/video/:id     : video oqimi (R2, Range bilan, seek ishlaydi)
// - boshqa so'rovlar   : index.html (ASSETS)

// Google ID tokenini tekshiradi (imzo, muddat, aud). Yaroqli bo'lsa payload qaytaradi.
function b64url(s) {
  let x = s.replace(/-/g, "+").replace(/_/g, "/");
  while (x.length % 4) x += "=";
  return x;
}

async function verifyGoogle(token, env) {
  try {
    const [h, p, s] = token.split(".");
    if (!h || !p || !s) return null;
    const header = JSON.parse(atob(b64url(h)));
    const payload = JSON.parse(atob(b64url(p)));
    const okIss = payload.iss === "accounts.google.com" || payload.iss === "https://accounts.google.com";
    if (payload.aud !== env.GOOGLE_CLIENT_ID || !okIss || payload.exp * 1000 < Date.now()) return null;
    const certs = await (await fetch("https://www.googleapis.com/oauth2/v3/certs")).json();
    const jwk = certs.keys.find(k => k.kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const sig = Uint8Array.from(atob(b64url(s)), c => c.charCodeAt(0));
    const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, new TextEncoder().encode(h + "." + p));
    return ok ? payload : null;
  } catch (e) {
    return null;
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(req);
    }

    if (url.pathname === "/api/videos" && req.method === "GET") {
      const list = (await env.META.get("videos", "json")) || [];
      return Response.json(list);
    }

    if (url.pathname === "/api/upload" && req.method === "POST") {
      const gp = await verifyGoogle(req.headers.get("x-google-token") || "", env);
      if (!gp || gp.email !== env.ADMIN_EMAIL || !gp.email_verified) {
        return new Response("Ruxsat yo'q", { status: 401 });
      }
      const fd = await req.formData();
      const meta = JSON.parse(fd.get("meta"));
      const file = fd.get("video");
      if (!file || typeof file === "string") {
        return new Response("Fayl yo'q", { status: 400 });
      }
      await env.VIDEOS.put("v/" + meta.id, file.stream(), {
        httpMetadata: { contentType: file.type || "video/mp4" },
      });
      const list = (await env.META.get("videos", "json")) || [];
      list.unshift({
        id: meta.id, title: meta.title, channel: meta.channel || "me", cat: meta.cat,
        views: 0, ago: "hozirgina", dur: meta.dur || "0:00", emoji: "🎬",
        bg: "linear-gradient(135deg,#667eea,#764ba2)", desc: meta.desc || "",
        thumb: meta.thumb || "", short: !!meta.short, remote: true, hasFile: true,
      });
      await env.META.put("videos", JSON.stringify(list));
      return Response.json({ ok: true });
    }

    if (url.pathname.startsWith("/api/video/") && req.method === "GET") {
      const id = url.pathname.split("/").pop();
      const obj = await env.VIDEOS.get("v/" + id, { range: req.headers });
      if (!obj) return new Response("Topilmadi", { status: 404 });
      const headers = {
        "Content-Type": obj.httpMetadata?.contentType || "video/mp4",
        "Accept-Ranges": "bytes",
      };
      if (obj.range) {
        const { offset, length } = obj.range;
        headers["Content-Range"] = `bytes ${offset}-${offset + length - 1}/${obj.size}`;
        headers["Content-Length"] = String(length);
        return new Response(obj.body, { status: 206, headers });
      }
      headers["Content-Length"] = String(obj.size);
      return new Response(obj.body, { headers });
    }

    return new Response("Topilmadi", { status: 404 });
  },
};
