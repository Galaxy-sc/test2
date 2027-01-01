import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.js";

test("OAuth errors are HTML-escaped but preserved in the script payload", async () => {
  const originalFetch = globalThis.fetch;

  const originalMessage =
    "OAuth error: user's account <foo> & bar </script>";

  const csrfToken = "test-csrf-token";
  const state = btoa(
    unescape(
      encodeURIComponent(
        JSON.stringify({ csrf: csrfToken, name: null })
      )
    )
  );

  globalThis.fetch = async () => {
    throw new Error(originalMessage);
  };

  try {
    const request = new Request(
      `https://crt.owasp.org/?code=test-code&state=${encodeURIComponent(state)}`,
      {
        headers: {
          Cookie: `__Host-owasp_oauth_csrf=${csrfToken}`,
        },
      }
    );

    const response = await worker.fetch(request, {
      GITHUB_CLIENT_ID: "test-client",
      GITHUB_CLIENT_SECRET: "test-secret",
    });

    assert.equal(response.status, 200);

    const html = await response.text();

    // HTML must contain the escaped error message.
    assert.ok(
      html.includes(
        "OAuth error: user&#39;s account &lt;foo&gt; &amp; bar &lt;/script&gt;"
      )
    );

    // JavaScript must serialize the original, unescaped message.
    assert.ok(
      html.includes(
        String.raw`const errMsg = "OAuth error: user's account \u003cfoo> & bar \u003c/script>";`
      )
    );

    // Both delivery mechanisms must use the same original message.
    assert.ok(
      html.includes(
        "window.opener.postMessage({ status: 'error', message: errMsg }, targetOrigin)"
      )
    );

    assert.ok(
      html.includes(
        "encodeURIComponent(errMsg)"
      )
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("/status reads cert and attempt records with no-store", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  const encode = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64");

  globalThis.fetch = async (rawUrl, init = {}) => {
    const u = String(rawUrl);
    calls.push(u);
    assert.match(init.headers?.Authorization || "", /^Bearer test-pat$/);
    if (u.includes("/contents/certs/42.json")) {
      return new Response(JSON.stringify({ content: encode({ id: 42, commits: 3 }) }), { status: 200 });
    }
    if (u.includes("/contents/attempts/42.json")) {
      return new Response(JSON.stringify({ content: encode({ status: "error", message: "x" }) }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  try {
    const env = { REPO_OWNER: "o", REPO_NAME: "r", ADMIN_GITHUB_PAT: "test-pat" };

    const statusRes = await worker.fetch(
      new Request("https://crt.owasp.org/status?id=42"),
      env
    );
    assert.equal(statusRes.status, 200);
    assert.equal(statusRes.headers.get("Cache-Control"), "no-store");
    assert.equal(statusRes.headers.get("Access-Control-Allow-Origin"), "*");
    assert.deepEqual(await statusRes.json(), {
      cert: { id: 42, commits: 3 },
      attempt: { status: "error", message: "x" }
    });
    assert.equal(calls.length, 2);

    const certRes = await worker.fetch(
      new Request("https://crt.owasp.org/cert?id=42"),
      env
    );
    assert.equal(certRes.status, 200);
    assert.deepEqual(await certRes.json(), { id: 42, commits: 3 });

    const missingRes = await worker.fetch(
      new Request("https://crt.owasp.org/status?id=42"),
      env
    );
    assert.equal(missingRes.status, 200);

    const badRes = await worker.fetch(
      new Request("https://crt.owasp.org/status?id=abc"),
      env
    );
    assert.equal(badRes.status, 400);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
