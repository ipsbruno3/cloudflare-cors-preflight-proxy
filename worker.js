/**
 * Cors Proxy Bypass For Creao.ai
 * Learn more at https://github.com/ipsbruno/cors-bypass-cloudflare
 */

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const target = url.searchParams.get("url");

    if (!target) {
      return new Response("Missing ?url= parameter", { status: 400 });
    }

    // Segurança opcional (blocklist)
    const blocked = ["google.com", "cloudflare.com"];
    let targetUrl;
    try {
      targetUrl = new URL(target);
      if (blocked.some(bad => targetUrl.hostname.includes(bad))) {
        return new Response("Forbidden target", { status: 403 });
      }
    } catch (e) {
      return new Response("Invalid url parameter", { status: 400 });
    }

    // CORS para todas as respostas
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "*",
    };

    // Preflight CORS (OPTIONS do navegador)
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders,
      });
    }

    // Clona método, headers e body
    const init = {
      method: request.method,           // GET / POST / PUT / DELETE etc
      headers: new Headers(request.headers),
    };

    // Remove cabeçalhos que atrapalham
    init.headers.delete("origin");
    init.headers.delete("referer");
    init.headers.delete("host");

    // Só métodos com body
    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = request.body;        // stream é repassado direto
    }

    let upstream;
    try {
      upstream = await fetch(targetUrl.toString(), init);
    } catch (e) {
      return new Response("Upstream fetch failed: " + e.toString(), {
        status: 502,
        headers: corsHeaders,
      });
    }

    // Copia resposta e injeta CORS
    const respHeaders = new Headers(upstream.headers);
    for (const [k, v] of Object.entries(corsHeaders)) {
      respHeaders.set(k, v);
    }

    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: respHeaders,
    });
  },
};
