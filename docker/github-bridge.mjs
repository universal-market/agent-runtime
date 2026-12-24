// Loopback bridge that exposes ONLY the GitHub routes of the host proxy.
//
// Claude's Bash sandbox has its own network namespace and reaches the container through Claude's
// host-name-filtered proxy. Allowing 127.0.0.1 there would also expose `t3 serve`, and forwarding the
// whole proxy socket would expose the authenticated Tilori/Market routes, so this listens on a
// separate loopback address and forwards GitHub paths only.
import http from "node:http";

const SOCKET = process.env.AGENT_PROXY_SOCKET || "/run/agent/proxy.sock";
const HOST = process.env.GITHUB_BRIDGE_HOST || "127.0.0.2";
const PORT = Number(process.env.GITHUB_BRIDGE_PORT || "8181");
const ALLOWED = ["/github/", "/github-api/"];

/** Normalized path to forward, or undefined when it is not a GitHub route. */
function githubPath(rawUrl) {
  let url;
  try {
    // Prefixing (not resolving) keeps `//host/...` and absolute-form targets from changing the origin.
    url = new URL(`http://bridge${rawUrl}`);
  } catch {
    return undefined;
  }
  if (url.host !== "bridge" || !ALLOWED.some((p) => url.pathname.startsWith(p))) return undefined;
  // Encoded separators could be decoded into `..` segments further along.
  if (/%2e|%2f|%5c/i.test(url.pathname) && /(^|\/)\.\.(\/|$)/.test(url.pathname.replace(/%2e/gi, ".").replace(/%2f|%5c/gi, "/"))) {
    return undefined;
  }
  return url.pathname + url.search;
}

const server = http.createServer((req, res) => {
  const path = githubPath(req.url ?? "");
  if (!path) {
    res.writeHead(403, { "content-type": "text/plain" }).end("Only GitHub routes are available here.\n");
    return;
  }
  const upstream = http.request(
    { socketPath: SOCKET, method: req.method, path, headers: req.headers },
    (up) => {
      res.writeHead(up.statusCode ?? 502, up.headers);
      up.pipe(res);
      up.on("error", () => res.destroy());
    },
  );
  upstream.on("error", () => {
    if (res.headersSent) res.destroy();
    else res.writeHead(502, { "content-type": "text/plain" }).end("GitHub proxy unavailable.\n");
  });
  res.on("close", () => upstream.destroy());
  req.pipe(upstream);
});
server.requestTimeout = 0; // large pushes
server.listen(PORT, HOST);
