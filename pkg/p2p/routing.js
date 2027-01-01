"use strict";
// Rates are payload bytes per millisecond. All timestamps are local to
// the worker. Never compare a window performance.now() against this clock.
const MiB = 1024 * 1024;
class LinkPolicy {
  constructor() {
    this.generation = 0;
    this.reset();
  }
  reset() {
    this.until = this.warmUntil = this.historyUntil = this.rttUntil = 0;
    this.https = this.recent = this.rtt = 0;
    this.generation++;
  }
  prefer(route, now, rate) {
    this.preference = route;
    this.https = rate;
    this.warmUntil = 0;
    this.until = now + (route === "https" ? 20000 : 30000);
    this.generation++;
  }
  route(now) {
    if (now < this.until) return this.preference;
    if (now < this.warmUntil) return this.warm;
    return "auto";
  }
  // ICE RTT limits the amount deliverable per ACK window. It does not
  // measure DataChannel bandwidth. A first direct attempt remains provisional.
  ceiling(now) {
    return now < this.rttUntil ? MiB / Math.max(1, this.rtt) : Infinity;
  }
  prime(info, now) {
    if (now < this.until) return;
    const { bytes, ms, age, rtt, recentBps, recentMs } = info;
    if (
      Number.isFinite(recentBps) &&
      recentBps > 0 &&
      Number.isFinite(recentMs) &&
      recentMs > 0
    ) {
      this.recent = recentBps / 1000;
      this.historyUntil = now + Math.min(recentMs, 30000);
    }
    if (Number.isFinite(rtt) && rtt >= 0 && rtt < 5000) {
      this.rtt = rtt;
      this.rttUntil = now + 15000;
    }
    if (
      ![bytes, ms, age].every(Number.isFinite) ||
      age < 0 ||
      age >= 20000 ||
      bytes < (now < this.historyUntil ? MiB / 4 : MiB) ||
      ms <= 0
    )
      return;
    const rate = bytes / ms;
    const expires = now + 20000 - age;
    this.warmUntil = 0;
    if (bytes >= 8 * MiB && rate >= (64 * MiB) / 1000) {
      this.warm = "https";
      this.warmUntil = expires;
      return;
    }
    const prior = now < this.historyUntil;
    if (ms < (prior ? 150 : 250) || now >= this.rttUntil) return;
    const potential = this.ceiling(now);
    if (prior && Math.min(this.recent, potential) < rate * 0.8) {
      this.warm = "https";
      this.warmUntil = Math.min(expires, this.historyUntil, this.rttUntil);
      return;
    }
    if (potential < 2 * rate || this.rtt > 100) return;
    if (
      prior
        ? this.recent > 1.5 * rate
        : rate < (4 * MiB) / 1000 && this.rtt <= 60
    ) {
      this.https = rate;
      this.warm = "trial";
      this.warmUntil = Math.min(
        expires,
        this.rttUntil,
        prior ? this.historyUntil : now + 12000,
      );
    }
  }
}

class PathTrial {
  constructor(policy, size, notify, { generation, https } = policy) {
    this.policy = policy;
    this.generation = generation;
    this.size = size;
    this.notify = notify;
    this.baseline = https;
    this.observed = this.wins = this.losses = 0;
    this.directBytes = this.directWait = 0;
    this.decided = this.confirmed = false;
    this.resetWindow();
  }
  resetWindow() {
    this.bytes = this.ms = this.sourceMS = 0;
  }
  stay(now, rate, reason = "stay") {
    this.decided = true;
    if (this.generation === this.policy.generation)
      this.policy.prefer("https", now, rate);
    this.notify("stay", reason);
  }
  http(n, waited, left, now, sourceMS = 0) {
    if (this.decided) return;
    if (this.generation !== this.policy.generation || this.size < MiB) {
      this.decided = true;
      return this.notify("stay");
    }
    this.bytes += n;
    this.ms += waited;
    this.sourceMS += sourceMS;
    this.observed += waited;
    const read = this.size - left;
    if (read >= 8 * MiB && this.observed < 100)
      return this.stay(now, read / Math.max(1, this.observed), "fast");
    if (!left) {
      this.decided = true;
      return;
    }
    if (this.ms < 90) return;
    const rate = this.bytes / this.ms;
    const source = this.bytes / Math.max(0.001, this.sourceMS);
    this.resetWindow();
    const prior = now < this.policy.historyUntil;
    const cap = Math.min(
      source,
      this.policy.ceiling(now),
      prior ? this.policy.recent : Infinity,
    );
    // No dummy packets. For an unknown path, only try real bytes when
    // the tunnel is consistently slow and there is useful time to save.
    const worth =
      (prior || rate < (12 * MiB) / 1000) &&
      cap > 1.35 * rate &&
      left >= 512 * 1024 &&
      left / rate - left / cap > 300;
    this.wins = worth ? this.wins + 1 : 0;
    if (this.wins >= 2) {
      this.decided = true;
      this.baseline = rate;
      return this.notify("switch");
    }
    if (
      (!worth && this.observed >= 550) ||
      this.observed >= 2500 ||
      left < 256 * 1024
    )
      this.stay(now, rate);
  }
  // Count only time for which the reader actually requested data. Promote
  // a guess to a reusable preference only on measured downstream goodput.
  slow(n, waited, left, now) {
    if (!this.baseline) return false;
    this.bytes += n;
    this.ms += waited;
    const rate = this.bytes / Math.max(1, this.ms);
    // A low-bandwidth path may still win decisively without delivering
    // 256 KiB in one short downgrade window.
    if (!this.confirmed) {
      this.directBytes += n;
      this.directWait += waited;
    }
    if (
      !this.confirmed &&
      this.directBytes >= 256 * 1024 &&
      this.directWait >= 5 &&
      this.directBytes / this.directWait > 1.35 * this.baseline &&
      rate > 1.35 * this.baseline
    ) {
      this.confirmed = true;
      this.losses = 0;
      if (this.policy.generation === this.generation)
        this.policy.prefer("rtc", now, this.baseline);
      this.resetWindow();
      return false;
    }
    if (this.ms < (this.confirmed ? 500 : 180)) return false;
    this.resetWindow();
    this.losses =
      rate * (this.confirmed ? 1.3 : 1.1) < this.baseline ? this.losses + 1 : 0;
    return this.losses >= 2 && left / rate - left / this.baseline > 300;
  }
}

// Binary HTTPS records may straddle arbitrary Fetch read boundaries.
// Read a single bounded record at a time; zero transfers ownership to RTC.
class RecordReader {
  constructor(reader) {
    this.reader = reader;
    this.rest = new Uint8Array(0);
  }
  async exact(n) {
    if (this.rest.length >= n) {
      const data = this.rest.subarray(0, n);
      this.rest = this.rest.subarray(n);
      return data;
    }
    const data = new Uint8Array(n);
    let used = 0;
    while (used < n) {
      if (!this.rest.length) {
        const { done, value } = await this.reader.read();
        if (done) throw Error("truncated HTTPS record");
        this.rest = value;
      }
      const take = Math.min(n - used, this.rest.length);
      data.set(this.rest.subarray(0, take), used);
      this.rest = this.rest.subarray(take);
      used += take;
    }
    return data;
  }
  async next() {
    const header = await this.exact(4);
    const n = new DataView(header.buffer, header.byteOffset, 4).getUint32(0);
    if (n > 65536 + 4) throw Error("invalid HTTPS record");
    return this.exact(n);
  }
}
