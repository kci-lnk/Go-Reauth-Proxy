(() => {
  "use strict";
  const base = "/__fnknock_p2p__/v1/";
  if (
    location.protocol !== "https:" ||
    !crypto.randomUUID ||
    !window.TextDecoderStream ||
    !AbortSignal.timeout ||
    !window.isSecureContext ||
    !navigator.serviceWorker ||
    !window.RTCPeerConnection ||
    window.top !== window
  )
    return;
  const sw = navigator.serviceWorker;
  let pc,
    channel,
    port,
    peer,
    timer,
    deadline,
    stopped = false;
  const post = async (action, data = {}) => {
    const response = await fetch(base + action, {
      method: "POST",
      keepalive: action === "close",
      mode: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: { "Content-Type": "application/json", "X-Fn-Peer": peer || "" },
      body: JSON.stringify(data),
      signal: AbortSignal.timeout(15000),
    });
    if (!response.ok) throw Error("unavailable");
    if (response.status !== 204) return response.json();
  };
  let observer,
    update,
    retry,
    since = 0,
    prior,
    network = 0;
  function reportPage() {
    if (!port || stopped || !performance.getEntriesByType) return;
    const now = performance.now();
    const samples = pageDelivery(
      [
        ...performance.getEntriesByType("navigation"),
        ...performance.getEntriesByType("resource"),
      ],
      location.origin,
      since,
      now,
    );
    const history = prior
      ? { recentBps: prior.bps, recentMs: prior.until - now }
      : {};
    port.postMessage({ type: "passive", ...samples, ...history });
  }
  async function inspectRoute() {
    if (!port || stopped || !pc.getStats) return;
    const generation = network;
    try {
      const rtt = await selectedRTT(pc);
      if (generation !== network || stopped || rtt === undefined) return;
      port?.postMessage({ type: "passive", rtt });
      reportPage();
    } catch {
      /* Stats are optional. Keep using the normal transfer path. */
    }
  }
  function stop() {
    if (stopped) return;
    stopped = true;
    if (peer) post("close").catch(() => {});
    observer?.disconnect();
    clearTimeout(update);
    clearTimeout(retry);
    clearInterval(timer);
    navigator.connection?.removeEventListener("change", networkChanged);
    window.removeEventListener("online", networkChanged);
    sw.removeEventListener("controllerchange", attach);
    clearTimeout(deadline);
    port?.postMessage({ type: "lost" });
    port?.close();
    port = null;
    pc?.close();
  }
  // A navigation download may have no FetchEvent.clientId. Associate an
  // explicit same-origin download with the live tab before it starts.
  document.addEventListener("click", (e) => {
    const link = e.target.closest?.("a[download]");
    if (
      !link ||
      !link.href ||
      !port ||
      channel.readyState !== "open" ||
      e.defaultPrevented ||
      e.button ||
      e.altKey ||
      e.metaKey ||
      e.shiftKey ||
      e.ctrlKey ||
      link.origin !== location.origin ||
      link.username ||
      link.password ||
      link.pathname.startsWith("/__")
    )
      return;
    e.preventDefault();
    const ticket = crypto.randomUUID();
    const href = link.href;
    const filename = link.download;
    const pair = new MessageChannel();
    let fired = false;
    function launch(url) {
      if (fired) return;
      fired = true;
      if (url !== href) {
        const frame = document.createElement("iframe");
        frame.hidden = true;
        frame.src = url;
        document.body.append(frame);
        setTimeout(() => frame.remove(), 60000);
        pair.port1.close();
        return;
      }
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      anchor.click();
      pair.port1.close();
    }
    pair.port1.onmessage = ({ data }) =>
      launch(data ? base + "download/" + ticket : href);
    port.postMessage({ type: "download", ticket, href, filename }, [
      pair.port2,
    ]);
    setTimeout(() => launch(href), 300);
  });
  function attach() {
    const controller = sw.controller;
    if (
      stopped ||
      !controller ||
      new URL(controller.scriptURL).pathname !== base + "sw.js" ||
      channel?.readyState !== "open"
    )
      return;
    port?.postMessage({ type: "lost" });
    port?.close();
    const pair = new MessageChannel();
    port = pair.port1;
    port.onmessage = ({ data }) => {
      if (channel.readyState === "open") {
        try {
          channel.send(JSON.stringify(data));
        } catch {
          stop();
        }
      }
    };
    controller.postMessage({ type: "fn-body-v1", peer }, [pair.port2]);
    reportPage();
    inspectRoute();
    clearTimeout(retry);
    retry = setTimeout(inspectRoute, 1000);
  }
  function networkChanged() {
    since = performance.now();
    network++;
    prior = null;
    port?.postMessage({ type: "network" });
    clearTimeout(retry);
    retry = setTimeout(inspectRoute, 500);
  }

  async function start() {
    if (
      (await sw.getRegistrations()).some((r) =>
        [r.active, r.waiting, r.installing].some(
          (w) => w && new URL(w.scriptURL).pathname !== base + "sw.js",
        ),
      )
    )
      return;
    window.addEventListener("pagehide", stop, { once: true });
    const info = await post("sessions");
    if (stopped) return;
    peer = info.peer;
    if (info.recentMs > 0)
      prior = { bps: info.recentBps, until: performance.now() + info.recentMs };
    navigator.connection?.addEventListener("change", networkChanged);
    window.addEventListener("online", networkChanged);
    // Registration and ICE setup can proceed independently once the
    // original login and route have been verified.
    sw.register(base + "sw.js", { scope: "/", updateViaCache: "none" }).catch(
      stop,
    );
    if (window.PerformanceObserver) {
      try {
        observer = new PerformanceObserver((list) => {
          if (
            !port ||
            update ||
            !list
              .getEntries()
              .some((e) => e.transferSize > 300 && e.encodedBodySize >= 65536)
          )
            return;
          update = setTimeout(() => {
            update = null;
            reportPage();
          }, 80);
        });
        observer.observe({ type: "resource" });
      } catch {
        /* Resource Timing is optional. */
      }
    }
    deadline = setTimeout(stop, 20000);
    sw.addEventListener("controllerchange", attach);
    pc = new RTCPeerConnection({
      iceServers: info.urls?.length ? [{ urls: info.urls }] : [],
    });
    channel = pc.createDataChannel("fnknock.body.v1", { ordered: true });
    channel.binaryType = "arraybuffer";
    channel.onmessage = ({ data }) => {
      if (data instanceof ArrayBuffer) port?.postMessage(data, [data]);
    };
    channel.onclose = stop;
    channel.onopen = () => {
      if (stopped) return;
      clearTimeout(deadline);
      attach();
      timer = setInterval(async () => {
        try {
          await post("renew");
          inspectRoute();
          // Wake an idle Service Worker. Its client map may have been evicted.
          const ping = new MessageChannel();
          ping.port1.onmessage = ({ data }) => {
            if (!data) attach();
            ping.port1.close();
          };
          if (
            sw.controller &&
            new URL(sw.controller.scriptURL).pathname === base + "sw.js"
          )
            sw.controller.postMessage({ type: "fn-ping", peer }, [ping.port2]);
        } catch {
          stop();
        }
      }, 12000);
    };
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === "failed") stop();
    };
    await pc.setLocalDescription(await pc.createOffer());
    if (pc.iceGatheringState !== "complete")
      await new Promise((resolve) => {
        const timeout = setTimeout(resolve, 3500);
        pc.onicegatheringstatechange = () => {
          if (pc.iceGatheringState === "complete") {
            clearTimeout(timeout);
            resolve();
          }
        };
      });
    await pc.setRemoteDescription(await post("offer", pc.localDescription));
  }
  start().catch(stop);
})();
