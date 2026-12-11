/** A small router, cookies, and HTML that escapes everything unless told otherwise. */
import http from "node:http";

export interface Req {
  method: string;
  path: string;
  query: URLSearchParams;
  params: Record<string, string>;
  headers: http.IncomingHttpHeaders;
  cookies: Record<string, string>;
  /** Raw body text (limited to 1 MB). */
  body: string;
  raw: http.IncomingMessage;
}

export interface Res {
  status: number;
  headers: Record<string, string | string[]>;
  body: string | Buffer;
}

export type Handler = (req: Req) => Promise<Res> | Res;

export class Router {
  private routes: Array<{ method: string; pattern: RegExp; keys: string[]; handler: Handler }> = [];

  on(method: string, path: string, handler: Handler): this {
    const keys: string[] = [];
    const pattern = new RegExp(
      "^" + path.replace(/\/:(\w+)/g, (_, k: string) => (keys.push(k), "/([^/]+)")) + "$",
    );
    this.routes.push({ method, pattern, keys, handler });
    return this;
  }
  get(path: string, h: Handler) {
    return this.on("GET", path, h);
  }
  post(path: string, h: Handler) {
    return this.on("POST", path, h);
  }

  match(method: string, path: string): { handler: Handler; params: Record<string, string> } | null {
    for (const r of this.routes) {
      if (r.method !== method) continue;
      const m = r.pattern.exec(path);
      if (!m) continue;
      const params: Record<string, string> = {};
      r.keys.forEach((k, i) => (params[k] = decodeURIComponent(m[i + 1]!)));
      return { handler: r.handler, params };
    }
    return null;
  }
}

export const MAX_BODY = 1024 * 1024;

export function readBody(req: http.IncomingMessage, limit = MAX_BODY): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > limit) {
        reject(Object.assign(new Error("too large"), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export function parseCookies(header?: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

export function cookie(name: string, value: string, opts: { maxAge?: number; secure: boolean }): string {
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/", "HttpOnly", "SameSite=Lax"];
  if (opts.secure) parts.push("Secure");
  if (opts.maxAge !== undefined) parts.push(`Max-Age=${opts.maxAge}`);
  return parts.join("; ");
}

/** Form fields from a urlencoded body. */
export const form = (req: Req) => new URLSearchParams(req.body);

// --- Responses ---

const SECURITY_HEADERS = {
  "content-security-policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self' https://accounts.google.com https://login.microsoftonline.com",
  "x-content-type-options": "nosniff",
  "referrer-policy": "same-origin",
};

export const json = (status: number, body: unknown): Res => ({ status, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: JSON.stringify(body) });
export const page = (body: Html, status = 200, headers: Record<string, string | string[]> = {}): Res => ({
  status,
  headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", ...SECURITY_HEADERS, ...headers },
  body: body.html,
});
export const redirect = (to: string, headers: Record<string, string | string[]> = {}): Res => ({ status: 303, headers: { location: to, ...headers }, body: "" });
export const text = (status: number, body: string): Res => ({ status, headers: { "content-type": "text/plain; charset=utf-8" }, body });

// --- HTML ---

/** HTML that is already safe. Only `html` and `raw` make these. */
export class Html {
  constructor(readonly html: string) {}
  toString() {
    return this.html;
  }
}

export const escape = (v: unknown): string =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Every value is escaped, unless it is Html already (or a list of them). */
export function html(strings: TemplateStringsArray, ...values: unknown[]): Html {
  let out = strings[0]!;
  values.forEach((v, i) => {
    out += render(v) + strings[i + 1]!;
  });
  return new Html(out);
}
function render(v: unknown): string {
  if (v instanceof Html) return v.html;
  if (Array.isArray(v)) return v.map(render).join("");
  if (v === null || v === undefined || v === false) return "";
  return escape(v);
}
/** Trusted markup only: never text from people, machines or agents. */
export const raw = (s: string) => new Html(s);

export function serve(router: Router, opts: { onError: (e: unknown) => void }) {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://x");
      const m = router.match(req.method ?? "GET", url.pathname);
      let out: Res;
      if (!m) out = text(404, "Not found");
      else {
        const body = req.method === "POST" || req.method === "PUT" || req.method === "PATCH" ? await readBody(req) : "";
        out = await m.handler({ method: req.method ?? "GET", path: url.pathname, query: url.searchParams, params: m.params, headers: req.headers, cookies: parseCookies(req.headers.cookie), body, raw: req });
      }
      res.writeHead(out.status, out.headers);
      res.end(out.body);
    } catch (e) {
      const status = (e as { status?: number }).status ?? 500;
      if (status >= 500) opts.onError(e);
      res.writeHead(status, { "content-type": "text/plain; charset=utf-8" });
      res.end(status === 413 ? "Too large" : status === 400 ? "Bad request" : "Something went wrong");
    }
  });
}
