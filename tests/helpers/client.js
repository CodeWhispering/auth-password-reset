/** Cliente HTTP de teste com "pote de cookies" (como um navegador) e o cabeçalho anti-CSRF. */
export function client(base, { ua = 'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0 Safari/537.36', ip = null } = {}) {
  const jar = new Map();
  const call = async (method, path, body, extra = {}) => {
    const headers = { 'User-Agent': ua, 'X-Requested-With': 'fetch', ...extra };
    if (jar.size) headers.Cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (ip) headers['X-Forwarded-For'] = ip;
    const res = await fetch(base + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';');
      const [k, v] = pair.split('=');
      if (v) jar.set(k, v);
      else jar.delete(k);
    }
    const data = res.status === 204 ? null : await res.json().catch(() => null);
    return { status: res.status, data, headers: res.headers };
  };
  return { call, jar, get: (p) => call('GET', p), post: (p, b = {}) => call('POST', p, b), del: (p) => call('DELETE', p) };
}
