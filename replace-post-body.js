/**
 * Surge 脚本：拦截指定域名的 POST 响应，精确替换三组标识

 */

const DEFAULT_RULES = [
  { match: "exact", from: "g1.ios.30tb.ai.pro.m", to: "com.google.one.30tb.m", enabled: true },
  { match: "exact", from: "g1.ios.2tb.ai.m", to: "com.google.GoogleMobile.30tb.m", enabled: true },
  { match: "exact", from: "g1.ios.20tb.m.v2", to: "g1.ios.20tb.m", enabled: true },
];

// true = 只处理 POST；false = 所有请求方法都处理
const ONLY_POST = true;

// ---------------- 以下无需修改 ----------------

function parseArgs(raw) {
  const out = {};
  if (typeof raw !== "string" || !raw.trim()) return out;
  const cleaned = raw.trim().replace(/^["']|["']$/g, "");
  for (const part of cleaned.split("&")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function getCustomPairs() {
  const args = parseArgs(typeof $argument === "string" ? $argument : "");
  const pairs = [];
  for (let i = 1; i <= 20; i++) {
    const from = args[`old${i}`];
    const to = args[`new${i}`];
    if (from && to && from !== to) pairs.push([from, to]);
  }
  return pairs;
}

function replaceBody(body) {
  const customPairs = getCustomPairs();
  if (customPairs.length > 0) {
    for (const [from, to] of customPairs) {
      body = body.split(from).join(to);
    }
    return body;
  }

  const replacements = new Map(
    DEFAULT_RULES.filter(({ match, enabled }) => match === "exact" && enabled)
      .map(({ from, to }) => [from, to])
  );
  const plainValue = body.trim();
  if (replacements.has(plainValue)) {
    return body.replace(plainValue, () => replacements.get(plainValue));
  }

  return body.replace(/"(?:[^"\\]|\\[\s\S])*"(\s*:)?/g, (literal, keySeparator) => {
    if (keySeparator) return literal;
    try {
      const replacement = replacements.get(JSON.parse(literal));
      return replacement === undefined ? literal : JSON.stringify(replacement);
    } catch {
      return literal;
    }
  });
}

if (ONLY_POST && ($request.method || "").toUpperCase() !== "POST") {
  $done({});
} else {
  const originalBody = $response.body;
  if (typeof originalBody !== "string" || !originalBody) {
    $done({});
  } else {
    const body = replaceBody(originalBody);
    if (body === originalBody) {
      $done({});
    } else {
      const headers = { ...$response.headers };
      for (const key of Object.keys(headers)) {
        if (key.toLowerCase() === "content-length") delete headers[key];
      }
      $done({ body, headers });
    }
  }
}
