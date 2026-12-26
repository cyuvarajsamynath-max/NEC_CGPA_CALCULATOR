// Cloudflare Worker: checks the Turnstile token with your SECRET key.
// The secret key stays here on Cloudflare. It is never put in the website files.
//
// Settings to add on the Worker (Settings > Variables and Secrets):
//   TURNSTILE_SECRET  (type: Secret)  your Turnstile secret key
//   ALLOWED_ORIGIN    (type: Text)    https://cyuvarajsamynath-max.github.io

export default {
  async fetch(request, env) {
    const allowed = env.ALLOWED_ORIGIN;
    const origin = request.headers.get("Origin") || "";

    const cors = {
      "Access-Control-Allow-Origin": allowed,
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Vary": "Origin"
    };
    const reply = (data, status) =>
      new Response(JSON.stringify(data), {
        status: status,
        headers: { ...cors, "Content-Type": "application/json" }
      });

    if (request.method === "OPTIONS") return new Response(null, { headers: cors });
    if (request.method !== "POST") return reply({ success: false, error: "method" }, 405);
    if (origin !== allowed) return reply({ success: false, error: "origin" }, 403);

    let body;
    try { body = await request.json(); } catch (e) { return reply({ success: false, error: "json" }, 400); }

    const token = body && body.token;
    if (typeof token !== "string" || token.length === 0 || token.length > 2048) {
      return reply({ success: false, error: "token" }, 400);
    }

    const form = new FormData();
    form.append("secret", env.TURNSTILE_SECRET);
    form.append("response", token);
    const ip = request.headers.get("CF-Connecting-IP");
    if (ip) form.append("remoteip", ip);

    const result = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: form
    });
    const data = await result.json();

    return reply({ success: data.success === true }, 200);
  }
};
