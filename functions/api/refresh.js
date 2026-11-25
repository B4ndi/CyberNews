// Cloudflare Pages Function: POST /api/refresh starts the "Build morning feed" workflow on GitHub.
// The whole site sits behind Cloudflare Access, so only you can call it.
// Needs the Pages secret GH_DISPATCH_TOKEN (fine-grained GitHub token, Actions: read & write on this repo).

const REPO = "B4ndi/CyberNews";
const WORKFLOW = "daily.yml";

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

export async function onRequestPost({ request, env }) {
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin) return json({ ok: false, error: "bad origin" }, 403);
  if (!env.GH_DISPATCH_TOKEN) return json({ ok: false, error: "GH_DISPATCH_TOKEN is not set" }, 503);

  const gh = (path, init = {}) =>
    fetch(`https://api.github.com/repos/${REPO}/actions/${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${env.GH_DISPATCH_TOKEN}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "blaude-feed-refresh",
        ...(init.headers || {}),
      },
    });

  // Don't queue another build if one is already running.
  const running = await gh(`workflows/${WORKFLOW}/runs?per_page=5`);
  if (running.ok) {
    const { workflow_runs = [] } = await running.json();
    if (workflow_runs.some((r) => r.status === "queued" || r.status === "in_progress")) {
      return json({ ok: true, alreadyRunning: true });
    }
  }

  const r = await gh(`workflows/${WORKFLOW}/dispatches`, { method: "POST", body: JSON.stringify({ ref: "main" }) });
  if (r.status === 204) return json({ ok: true });
  return json({ ok: false, error: `GitHub returned ${r.status}` }, 502);
}

export async function onRequest() {
  return json({ ok: false, error: "use POST" }, 405);
}
