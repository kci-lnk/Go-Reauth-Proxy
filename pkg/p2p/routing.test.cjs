// node --test pkg/p2p/routing.test.cjs
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const { LinkPolicy, PathTrial, RecordReader, MiB, pageDelivery, selectedRTT } =
  vm.runInNewContext(
    fs.readFileSync(__dirname + "/timing.js", "utf8") +
      "\n" +
      fs.readFileSync(__dirname + "/routing.js", "utf8") +
      "\n({LinkPolicy, PathTrial, RecordReader, MiB, pageDelivery, selectedRTT})",
    { URL },
  );

function run(policy = new LinkPolicy(), size = 64 * MiB) {
  const events = [];
  const trial = new PathTrial(policy, size, (t) => events.push(t));
  return { policy, events, trial };
}

test("page traffic is same-origin, uncached and counted once over overlapping intervals", () => {
  const origin = "https://example.org";
  const entry = {
    name: origin + "/a",
    initiatorType: "script",
    startTime: 2,
    responseStart: 10,
    responseEnd: 510,
    encodedBodySize: MiB,
    transferSize: MiB + 300,
  };
  const ignored = [
    { name: origin + ".test/a" },
    { name: origin + "/__fnknock_p2p__/v1/sw.js" },
    { transferSize: 0 },
    { transferSize: 300 },
    { deliveryType: "cache" },
    { responseStatus: 304 },
    { redirectEnd: 1 },
    { initiatorType: "fetch" },
    { startTime: 0 },
    { encodedBodySize: 100 },
  ];
  const sample = pageDelivery(
    [
      entry,
      { ...entry, responseStart: 210, responseEnd: 810 },
      { ...entry, responseStart: 910, responseEnd: 1010 },
      ...ignored.map((o) => ({ ...entry, ...o })),
    ],
    origin,
    1,
    1100,
  );
  assert.deepEqual({ ...sample }, { bytes: 3 * MiB, ms: 900, age: 90 });
  assert.equal(pageDelivery([entry], origin, 0, 22000).bytes, 0);
});
test("only the selected, connected ICE pair provides a latency hint", async () => {
  const pair = { state: "succeeded", currentRoundTripTime: 0.032 };
  const stats = new Map([
    ["old", { ...pair, currentRoundTripTime: 0.001 }],
    ["t", { type: "transport", selectedCandidatePairId: "new" }],
    ["new", pair],
  ]);
  const pc = { getStats: async () => stats };
  assert.equal(await selectedRTT(pc), 32);
  pair.state = "failed";
  assert.equal(await selectedRTT(pc), undefined);
});
const page = { bytes: 2 * MiB, ms: 800, age: 10, rtt: 35 };
test("warm starts need page evidence and low latency, with a bounded lifetime", () => {
  for (const patch of [
    { rtt: undefined },
    { rtt: 80 },
    { age: 20000 },
    { ms: 50 },
    { bytes: MiB / 2 },
    { ms: 300 },
  ]) {
    const p = new LinkPolicy();
    p.prime({ ...page, ...patch }, 100);
    assert.equal(p.route(101), "auto");
  }
  const p = new LinkPolicy();
  p.prime(page, 100);
  assert.equal(p.route(101), "trial");
  assert.equal(p.route(12100), "auto");
  p.prime({ ...page, bytes: 8 * MiB, ms: 100 }, 12500);
  assert.equal(p.route(12501), "https");
  p.reset();
  assert.equal(p.route(12502), "auto");
});
test("recent direct goodput refines a new page but expires and cannot replace current evidence", () => {
  const p = new LinkPolicy();
  const recent = { recentMs: 500, recentBps: 10 * MiB };
  p.prime(recent, 100);
  assert.equal(p.route(110), "auto");
  p.prime({ ...page, bytes: MiB / 2, ms: 160 }, 120);
  assert.equal(p.route(121), "trial");
  assert.equal(p.route(601), "auto");
  p.prime({ ...page, recentMs: 500, recentBps: MiB }, 700);
  assert.equal(p.route(701), "https");
  p.reset();
  assert.equal(p.route(702), "auto");
  assert.equal(p.recent, 0);
});
test("an already fast tunnel stays native without any synthetic probe", () => {
  const { events, trial, policy } = run();
  trial.http(8 * MiB, 45, 56 * MiB, 45);
  assert.deepEqual(events, ["stay"]);
  assert.equal(policy.route(1000), "https");
  assert.equal(policy.route(20100), "auto");
});

test("cold switch requires two wins. Only real RTC data confirms the preference", () => {
  const { trial, policy, events } = run();
  trial.http(MiB / 8, 110, 60 * MiB, 110);
  trial.http(2 * MiB, 120, 58 * MiB, 230);
  trial.http(MiB / 8, 120, 57 * MiB, 350);
  assert.deepEqual(events, []);
  trial.http(MiB / 8, 120, 56 * MiB, 470);
  assert.deepEqual(events, ["switch"]);
  assert.equal(policy.route(471), "auto");
  trial.slow(MiB / 4, 20, 54 * MiB, 490);
  assert.equal(policy.route(491), "rtc");
  assert.equal(policy.route(30491), "auto");
});
test("slow upstream, fast HTTPS and short tails keep the tunnel", () => {
  for (const [n, source, left] of [
    [MiB / 8, 119, 58 * MiB],
    [2 * MiB, 0, 55 * MiB],
    [MiB / 8, 0, 100 * 1024],
  ]) {
    const { trial, events } = run();
    for (let now = 120; now <= 720; now += 120)
      trial.http(n, 120, left, now, source);
    assert.deepEqual(events, ["stay"]);
  }
});
test("late metadata and in-flight trials cannot supersede fallback", () => {
  const policy = new LinkPolicy();
  policy.prime(page, 100);
  const snapshot = { ...policy };
  const { trial } = run(policy);
  policy.prefer("https", 200, 0);
  trial.slow(MiB, 25, 10 * MiB, 230);
  const events = [];
  const stale = new PathTrial(
    policy,
    64 * MiB,
    (t) => events.push(t),
    snapshot,
  );
  stale.http(MiB / 8, 120, 60 * MiB, 300);
  assert.deepEqual(events, ["stay"]);
  assert.equal(policy.route(301), "https");
});
test("a poor initial guess returns quickly, a confirmed route tolerates transient stalls", () => {
  const policy = new LinkPolicy();
  policy.prime(page, 100);
  const { trial } = run(policy);
  assert(!trial.slow(50000, 190, 10 * MiB, 290));
  assert(trial.slow(50000, 190, 10 * MiB, 480));
  const good = run(policy).trial;
  assert(!good.slow(MiB, 50, 10 * MiB, 550));
  assert(!good.slow(10000, 500, 5 * MiB, 1050));
  assert(!good.slow(2 * MiB, 500, 3 * MiB, 1550));
  assert(!good.slow(200000, 500, 2 * MiB, 2050));
  assert(good.slow(200000, 500, MiB, 2550));
  assert(!good.slow(200000, 500, 1024, 3050));
});
test("slow access links can still accumulate enough evidence across windows", () => {
  const policy = new LinkPolicy();
  policy.prime({ ...page, bytes: MiB, ms: 4000 }, 100);
  const { trial } = run(policy);
  for (let i = 1; i <= 4; i++)
    assert(!trial.slow(65536, 180, 3 * MiB, 100 + i * 180));
  assert.equal(policy.route(850), "rtc");
});
test("binary headers split across reads, zero marker, corruption and truncation", async () => {
  function records(...parts) {
    return new RecordReader({
      async read() {
        if (!parts.length) return { done: true };
        return { value: new Uint8Array(parts.shift()) };
      },
    });
  }
  const input = records([0], [0, 0], [3, 1, 2], [3, 0, 0, 0, 0]);
  assert.deepEqual(Array.from(await input.next()), [1, 2, 3]);
  assert.equal((await input.next()).length, 0);
  await assert.rejects(records([0, 0, 0, 5, 1]).next(), /truncated/);
  await assert.rejects(records([0, 1, 0, 5]).next(), /invalid/);
});
