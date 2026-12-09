import { createApp } from '../server/index.js';

const app = createApp();

export default function handler(req, res) {
  const urlObj = new URL(req.url || '/', 'http://localhost');
  const rewrittenPath = urlObj.searchParams.get('__path');
  if (rewrittenPath !== null) {
    urlObj.searchParams.delete('__path');
    const qs = urlObj.searchParams.toString();
    const cleanPath = rewrittenPath.replace(/^\/+/, '');
    req.url = `/api/${cleanPath}${qs ? `?${qs}` : ''}`;
  } else if (!urlObj.pathname.startsWith('/api')) {
    req.url = `/api${urlObj.pathname.startsWith('/') ? '' : '/'}${urlObj.pathname}${urlObj.search}`;
  }
  return app(req, res);
}
