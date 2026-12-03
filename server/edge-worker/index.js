import { generatedYaml, generatedSingBox, generatedStatus, generatedNodes } from './generated.mjs';
import { generatedFreeYaml, generatedFreeStatus } from './generated-free.mjs';

function json(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'cache-control': 'no-store',
    },
  });
}

function yaml(body) {
  return new Response(body, {
    status: 200,
    headers: {
      'content-type': 'text/yaml; charset=utf-8',
      'content-disposition': 'attachment; filename="Gemini-Node-Selector.yaml"',
      'access-control-allow-origin': '*',
      'cache-control': 'private, no-store',
      'profile-update-interval': '24',
      'subscription-userinfo': 'upload=0; download=0; total=1073741824000; expire=1893456000',
      'x-gns-origin': 'github-actions-cloud-probe',
      'x-gns-cached': 'false',
      'x-gns-stale': 'false',
      'x-gns-generated-at': String(generatedStatus.generated_at || ''),
    },
  });
}

function singboxResponse(body) {
  return new Response(body, {
    status: 200,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'content-disposition': 'attachment; filename="Gemini-Node-Selector.singbox.json"',
      'access-control-allow-origin': '*',
      'cache-control': 'private, no-store',
      'profile-update-interval': '24',
      'subscription-userinfo': 'upload=0; download=0; total=1073741824000; expire=1893456000',
      'x-gns-origin': 'github-actions-cloud-probe',
      'x-gns-cached': 'false',
      'x-gns-stale': 'false',
      'x-gns-generated-at': String(generatedStatus.generated_at || ''),
    },
  });
}

function freeYamlResponse(body) {
  return new Response(body, {
    status: 200,
    headers: {
      'content-type': 'text/yaml; charset=utf-8',
      'content-disposition': 'attachment; filename="GNS-Free-Nodes.yaml"',
      'access-control-allow-origin': '*',
      'cache-control': 'private, no-store',
      'profile-update-interval': '12',
      'subscription-userinfo': 'upload=0; download=0; total=1073741824000; expire=1893456000',
      'x-gns-origin': 'github-actions-cloud-probe',
      'x-gns-cached': 'false',
      'x-gns-stale': 'false',
      'x-gns-generated-at': String(generatedFreeStatus.generated_at || ''),
    },
  });
}

function isAuthorized(request, url, env) {
  const provided = url.searchParams.get('token') || request.headers.get('x-admin-token') || '';
  return Boolean(provided) && [env.GNS_TOKEN, env.GNS_ADMIN_TOKEN].includes(provided);
}

async function triggerGitHubWorkflow(env) {
  const token = env.GITHUB_TRIGGER_TOKEN;
  if (!token) {
    throw new Error('GITHUB_TRIGGER_TOKEN is not configured');
  }
  const repo = env.GITHUB_TRIGGER_REPO || 'lingion/swcc-residential';
  const workflow = env.GITHUB_TRIGGER_WORKFLOW || 'deploy-gns-container.yml';
  const endpoint = `https://api.github.com/repos/${repo}/actions/workflows/${workflow}/dispatches`;
  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'gns-residential-worker/1.0',
      'content-type': 'application/json',
    },
    body: JSON.stringify({ ref: 'main' }),
  });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`GitHub workflow_dispatch failed: ${res.status} ${text.slice(0, 500)}`);
  }
  return res.status;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === '/healthz') {
      return json({ status: 'ok', service: 'gemini-node-selector-edge', generated_at: generatedStatus.generated_at || null });
    }
    if (path.startsWith('/sub/')) {
      const token = path.slice('/sub/'.length);
      if (!token || token !== env.GNS_TOKEN) return new Response('Forbidden', { status: 403 });
      if ((url.searchParams.get('format') || '').toLowerCase() === 'singbox') {
        return singboxResponse(generatedSingBox);
      }
      return yaml(generatedYaml);
    }
    if (path.startsWith('/singbox/')) {
      const token = path.slice('/singbox/'.length);
      if (!token || token !== env.GNS_TOKEN) return new Response('Forbidden', { status: 403 });
      return singboxResponse(generatedSingBox);
    }
    if (path.startsWith('/status/')) {
      const token = path.slice('/status/'.length);
      if (!token || token !== env.GNS_TOKEN) return json({ error: 'Forbidden' }, 403);
      return json(generatedStatus);
    }
    if (path.startsWith('/free/')) {
      const token = path.slice('/free/'.length);
      if (!token || token !== env.GNS_FREE_TOKEN) return new Response('Forbidden', { status: 403 });
      return freeYamlResponse(generatedFreeYaml);
    }
    if (path.startsWith('/free-status/')) {
      const token = path.slice('/free-status/'.length);
      if (!token || token !== env.GNS_FREE_TOKEN) return json({ error: 'Forbidden' }, 403);
      return json(generatedFreeStatus);
    }
    if (path === '/admin/nodes') {
      if (!isAuthorized(request, url, env)) return json({ error: 'Forbidden' }, 403);
      if (url.searchParams.get('format') === 'json') return json({ status: generatedStatus, nodes: generatedNodes });
      return new Response('<html><body><h1>Gemini Node Selector</h1><pre>' + escapeHtml(JSON.stringify({ status: generatedStatus, nodes: generatedNodes }, null, 2)) + '</pre></body></html>', {
        headers: { 'content-type': 'text/html; charset=utf-8' },
      });
    }
    if (path === '/admin/refresh' && request.method === 'POST') {
      if (!isAuthorized(request, url, env)) return json({ error: 'Forbidden' }, 403);
      try {
        const status = await triggerGitHubWorkflow(env);
        return json({ accepted: true, status, message: 'GitHub workflow_dispatch triggered.' }, 202);
      } catch (err) {
        return json({ accepted: false, error: err.message }, 500);
      }
    }
    return json({ error: 'Not found' }, 404);
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      triggerGitHubWorkflow(env).then((status) => {
        console.log(`GitHub workflow_dispatch triggered (status ${status}) at ${new Date().toISOString()}`);
      }).catch((err) => {
        console.error(`GitHub workflow_dispatch error: ${err.message}`);
      })
    );
  },
};

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
}
