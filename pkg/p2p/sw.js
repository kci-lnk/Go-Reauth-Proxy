"use strict";
const base = "/__fnknock_p2p__/v1/";
const peers = new Map(),
  downloads = new Map();
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
// Keep native HTTPS requests native. A single decision notice per
// preference window reports intent, never an active transfer count.
function nativeChoice(p) {
  const until = Math.max(p.policy.until, p.policy.warmUntil);
  if (p.nativeUntil === until) return;
  p.nativeUntil = until;
  p.port.postMessage({
    type: "native",
    remaining: Math.ceil(until - performance.now()),
    reason: p.policy.warmUntil === until ? "page" : "native",
  });
}
self.addEventListener("message", (e) => {
  if (
    e.data?.type === "fn-ping" &&
    e.source?.id &&
    e.ports[0] &&
    e.origin === self.location.origin
  ) {
    const p = peers.get(e.source.id);
    const alive = !!p && !p.lost && p.key === e.data.peer;
    if (alive) p.last = Date.now();
    e.ports[0].postMessage(alive);
    return;
  }
  if (
    e.data?.type !== "fn-body-v1" ||
    !e.source?.id ||
    !e.ports[0] ||
    e.origin !== self.location.origin
  )
    return;
  const id = e.source.id;
  for (const [client, entry] of peers)
    if (!entry.streams.size && Date.now() - entry.last > 30000)
      peers.delete(client);
  const p = {
    last: Date.now(),
    key: e.data.peer,
    port: e.ports[0],
    streams: new Map(),
    policy: new LinkPolicy(),
    lost: false,
  };
  peers.set(id, p);
  p.port.onmessage = ({ data, ports }) => {
    if (data?.type === "passive") {
      p.policy.prime(data, performance.now());
      return;
    }
    if (data?.type === "network") {
      if (p.nativeUntil > performance.now())
        p.port.postMessage({ type: "native", remaining: 0 });
      p.nativeUntil = 0;
      p.policy.reset();
      return;
    }
    if (
      data?.type === "download" &&
      ports[0] &&
      p.policy.route(performance.now()) === "https"
    ) {
      nativeChoice(p);
      ports[0].postMessage(false);
      return;
    }
    if (data?.type === "download" && ports[0] && downloads.size < 32) {
      const url = new URL(data.href);
      if (url.origin !== location.origin || url.pathname.startsWith("/__"))
        return;
      downloads.set(data.ticket, { p, url: url.href, name: data.filename });
      ports[0].postMessage(true);
      setTimeout(() => downloads.delete(data.ticket), 10000);
      return;
    }
    if (data?.type === "lost") {
      p.lost = true;
      if (peers.get(id) === p) peers.delete(id);
      for (const stream of p.streams.values()) stream.recover();
    } else if (data instanceof ArrayBuffer && data.byteLength > 20) {
      const v = new DataView(data);
      if (
        v.getUint8(0) !== 1 ||
        v.getUint8(1) !== 1 ||
        v.getUint32(16) !== data.byteLength - 20
      )
        return;
      p.streams
        .get(v.getUint32(4))
        ?.push(Number(v.getBigUint64(8)), new Uint8Array(data, 20));
    }
  };
});
self.addEventListener("fetch", (e) => {
  const p = peers.get(e.clientId);
  const req = e.request,
    url = new URL(req.url);
  if (
    url.origin === location.origin &&
    url.pathname.startsWith(base + "download/")
  ) {
    const ticket = url.pathname.slice((base + "download/").length);
    const d = downloads.get(ticket);
    downloads.delete(ticket);
    if (d && req.method === "GET") e.respondWith(download(d, req.signal));
    return;
  }
  if (
    !p ||
    p.lost ||
    Date.now() - p.last > 30000 ||
    req.method !== "GET" ||
    url.origin !== location.origin ||
    url.pathname.startsWith("/__") ||
    req.mode === "navigate" ||
    req.credentials === "omit" ||
    !["video", "audio", ""].includes(req.destination) ||
    req.headers.has("If-Range") ||
    req.headers.get("Range")?.includes(",")
  )
    return;
  if (req.destination === "" && !req.headers.has("Range")) return;
  if (p.policy.route(performance.now()) === "https") return nativeChoice(p);
  e.respondWith(route(req, p));
});
async function download(d, signal) {
  const request = new Request(d.url, { credentials: "same-origin", signal });
  const result = await route(request, d.p);
  if (!result.ok || !result.body)
    return new Response(null, { status: result.status || 502 });
  // A ticket URL must never become a document that executes application HTML.
  const headers = new Headers(result.headers);
  headers.set("Content-Security-Policy", "sandbox; default-src 'none'");
  headers.set("X-Content-Type-Options", "nosniff");
  if (!/^attachment/i.test(headers.get("Content-Disposition") || "")) {
    const filename =
      d.name || new URL(d.url).pathname.split("/").pop() || "download";
    headers.set(
      "Content-Disposition",
      "attachment; filename*=UTF-8''" +
        encodeURIComponent(filename).replaceAll("'", "%27"),
    );
  }
  return new Response(result.body, { status: result.status, headers });
}

async function route(req, p) {
  const preference = p.policy.route(performance.now());
  if (preference === "https") return fetch(req);
  const decision = {
    generation: p.policy.generation,
    https: p.policy.https,
    preference,
  };
  const key = (preference === "auto" ? "auto." : "") + crypto.randomUUID();
  const headers = new Headers(req.headers);
  headers.set("X-Fn-Peer", p.key);
  headers.set("X-Fn-Request", key);
  const result = await fetch(
    new Request(req, {
      headers,
      mode: "same-origin",
      cache: "no-store",
      redirect: req.redirect,
    }),
  );
  if (
    result.headers.get("X-Fn-P2p") === "auto" &&
    result.headers.get("Content-Type") === "application/octet-stream"
  ) {
    const reader = result.body.getReader();
    const records = new RecordReader(reader);
    try {
      const meta = JSON.parse(new TextDecoder().decode(await records.next()));
      validateMetadata(key, meta);
      return receive(req, p, reader, meta, decision, records);
    } catch (e) {
      reader.cancel().catch(() => {});
      throw e;
    }
  }
  if (
    result.headers.get("X-Fn-P2p") !== "v1" ||
    result.headers.get("Content-Type") !== "text/event-stream"
  )
    return result.status === 206
      ? new Response(result.body, { status: 206, headers: result.headers })
      : result;
  const reader = result.body.pipeThrough(new TextDecoderStream()).getReader();
  let text = "";
  while (!text.includes("\n\n")) {
    const part = await reader.read();
    if (part.done || text.length > 32768) throw Error("metadata");
    text += part.value;
  }
  const meta = JSON.parse(text.slice(6, text.indexOf("\n\n")));
  validateMetadata(key, meta);
  return receive(req, p, reader, meta, decision);
}
function validateMetadata(key, meta) {
  if (
    meta.request !== key ||
    !Number.isSafeInteger(meta.size) ||
    meta.size <= 0 ||
    ![200, 206].includes(meta.status)
  )
    throw Error("binding");
}
function receive(req, p, reader, meta, decision, records) {
  const { id, size, token } = meta;
  let next = 0,
    committed = 0,
    controller,
    timeout,
    takeover = false,
    ended = false,
    pulling = false,
    relay;
  const queue = [];
  // An HTTPS takeover can outlive the tab's DataChannel heartbeat.
  const renewal = setInterval(async () => {
    if (!p.lost && Date.now() - p.last < 15000) return;
    try {
      const r = await fetch(base + "renew", {
        method: "POST",
        mode: "same-origin",
        redirect: "error",
        cache: "no-store",
        headers: { "Content-Type": "application/json", "X-Fn-Peer": p.key },
        body: "{}",
        signal: AbortSignal.timeout(8000),
      });
      if (!r.ok) throw Error("expired");
    } catch (e) {
      finish(e);
    }
  }, 10000);
  const notify = (type, reason) =>
    p.port.postMessage({ type, id, token, offset: committed, reason });
  const trial = new PathTrial(p.policy, size, notify, decision);
  let lastCredit = 0,
    waitingAt = null;
  function finish(error) {
    if (ended) return;
    ended = true;
    p.streams.delete(id);
    clearTimeout(timeout);
    clearInterval(renewal);
    if (error) {
      notify("cancel");
      reader.cancel().catch(() => {});
      relay?.cancel().catch(() => {});
      controller.error(error);
    } else controller.close();
  }
  function watchdog() {
    clearTimeout(timeout);
    if (!takeover && !ended && !queue.length && controller.desiredSize > 0) {
      waitingAt ??= performance.now();
      timeout = setTimeout(
        () => recover("timeout"),
        trial.confirmed || !trial.baseline ? 4000 : 900,
      );
    }
  }
  function flush() {
    if (ended || takeover || records) return;
    while (queue.length && controller.desiredSize > 0) {
      const block = queue.shift();
      controller.enqueue(block);
      committed += block.byteLength;
      notify("ack");
      const waited = waitingAt === null ? 0 : performance.now() - waitingAt;
      waitingAt = null;
      if (
        trial.slow(
          block.byteLength,
          waited,
          size - committed,
          performance.now(),
        )
      ) {
        recover("slow");
        return;
      }
    }
    if (committed === size) finish();
    else watchdog();
  }
  async function pullRelay() {
    if (pulling || !relay || ended) return;
    pulling = true;
    try {
      while (controller.desiredSize > 0 && !ended) {
        const { value, done } = await relay.read();
        if (ended) return;
        if (done || committed + value.byteLength > size)
          throw Error("truncated");
        controller.enqueue(value);
        committed += value.byteLength;
        if (committed === size) finish();
      }
    } catch (e) {
      finish(e);
    } finally {
      pulling = false;
    }
  }
  async function recover(reason = "lost") {
    if (takeover || ended || records) return;
    p.policy.prefer("https", performance.now(), 0);
    takeover = true;
    clearTimeout(timeout);
    queue.length = 0;
    try {
      const response = await fetch(base + "takeover", {
        method: "POST",
        credentials: "same-origin",
        mode: "same-origin",
        redirect: "error",
        cache: "no-store",
        headers: { "Content-Type": "application/json", "X-Fn-Peer": p.key },
        body: JSON.stringify({ id, token, offset: committed, reason }),
        signal: req.signal,
      });
      if (
        !response.ok ||
        response.headers.get("X-Fn-Offset") !== String(committed) ||
        response.headers.get("Content-Length") !== String(size - committed)
      )
        throw Error("handover");
      relay = response.body.getReader();
      await pullRelay();
    } catch (e) {
      finish(e);
    }
  }
  function activate() {
    next = committed;
    trial.resetWindow();
    if (p.lost) recover();
    else {
      notify("ready", decision.preference === "trial" ? "warm" : undefined);
      watchdog();
    }
    (async () => {
      while (true) {
        const { done, value } = await reader.read();
        if (
          done ||
          (typeof value === "string" && value.includes("event: error"))
        )
          break;
      }
      if (!ended && !takeover) finish(Error("upstream closed"));
    })().catch((e) => finish(e));
  }
  async function pullHTTP() {
    try {
      const start = performance.now();
      const frame = await records.next();
      if (ended) return;
      if (!frame.length) {
        records = null;
        activate();
        return;
      }
      if (frame.length <= 4) throw Error("empty HTTP block");
      const sourceMS =
        new DataView(frame.buffer, frame.byteOffset, 4).getUint32(0) / 1000;
      const block = frame.subarray(4);
      if (committed + block.length > size) throw Error("invalid HTTP length");
      controller.enqueue(block);
      committed += block.byteLength;
      const now = performance.now();
      if (!p.lost) {
        trial.http(block.length, now - start, size - committed, now, sourceMS);
        if (!trial.decided && committed - lastCredit >= 64 * 1024) {
          lastCredit = committed;
          notify("progress");
        }
      }
      if (committed === size) finish();
    } catch (e) {
      finish(e);
    }
  }
  const body = new ReadableStream({
    start(c) {
      controller = c;
      p.streams.set(id, {
        recover,
        push(offset, data) {
          if (ended || takeover || records) return;
          if (offset !== next || offset + data.byteLength > size)
            return recover("sequence");
          queue.push(data);
          next += data.byteLength;
          flush();
        },
      });
      if (!records) activate();
    },
    pull() {
      if (records) return pullHTTP();
      if (takeover) return pullRelay();
      flush();
    },
    cancel() {
      finish(Error("cancelled"));
    },
  });
  return new Response(body, { status: meta.status, headers: meta.headers });
}
