/** What the window may load and who may call the main process. */

import fs from "node:fs/promises";
import path from "node:path";

// The page has an origin of its own. With file:// every local file would count as the same site,
// and headers such as the content security policy would not apply.
export const APP_SCHEME = "app";
export const APP_URL = `${APP_SCHEME}://swarmsec/`;

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; " +
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
};

const CONTENT_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

/** Answers a request of the window with a file from `root`, and never from outside it. */
export async function serveAppFile(root: string, requestUrl: string): Promise<Response> {
  const notFound = new Response("Not found", { status: 404, headers: SECURITY_HEADERS });
  if (!requestUrl.startsWith(APP_URL)) return notFound;
  let name: string;
  try {
    name = decodeURIComponent(new URL(requestUrl).pathname).slice(1) || "index.html";
  } catch {
    return notFound;
  }
  const file = path.resolve(root, name);
  const type = CONTENT_TYPES[path.extname(file)];
  if (!type || name.includes("\0") || !file.startsWith(path.resolve(root) + path.sep)) {
    return notFound;
  }
  try {
    const body = new Uint8Array(await fs.readFile(file));
    return new Response(body, { headers: { ...SECURITY_HEADERS, "Content-Type": type } });
  } catch {
    return notFound;
  }
}

/** True for the app's own page. `devUrl` is the local Vite server during development. */
export function isAppPage(url: string, devUrl?: string): boolean {
  if (url.startsWith(APP_URL)) return true;
  if (!devUrl) return false;
  try {
    return new URL(url).origin === new URL(devUrl).origin;
  } catch {
    return false;
  }
}
