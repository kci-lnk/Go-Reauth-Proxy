// Aggregation stays in the page. No URL, navigation identifier, ICE
// candidate or address crosses the MessageChannel.
function pageDelivery(entries, origin, since, now) {
  const samples = [];
  for (const e of entries) {
    const start = e.responseStart,
      end = e.responseEnd,
      bytes = e.encodedBodySize;
    if (
      !["navigation", "script", "img", "css", "link", "font"].includes(
        e.initiatorType,
      ) ||
      ![start, end, bytes, e.transferSize, e.startTime].every(
        Number.isFinite,
      ) ||
      e.startTime < since ||
      end < now - 20000 ||
      end > now ||
      start <= 0 ||
      end <= start ||
      e.transferSize <= 300 ||
      bytes < 65536 ||
      e.transferSize < bytes ||
      e.deliveryType ||
      e.redirectEnd ||
      (e.responseStatus && e.responseStatus !== 200)
    )
      continue;
    let url;
    try {
      url = new URL(e.name);
    } catch {
      continue;
    }
    if (url.origin !== origin || url.pathname.startsWith("/__")) continue;
    samples.push({ start, end, bytes });
  }
  // Overlapping HTTP/2 resources share bandwidth. Count wall time once,
  // excluding idle gaps, and disregard isolated scheduler/TTFB delays.
  samples.sort((a, b) => a.start - b.start);
  let end = 0,
    ms = 0,
    bytes = 0;
  for (const s of samples) {
    ms += Math.max(0, s.end - Math.max(s.start, end));
    end = Math.max(end, s.end);
    bytes += s.bytes;
  }
  return { bytes, ms, age: now - end };
}

async function selectedRTT(pc) {
  const stats = await pc.getStats();
  for (const report of stats.values()) {
    if (report.type !== "transport" || !report.selectedCandidatePairId)
      continue;
    const pair = stats.get(report.selectedCandidatePairId);
    if (
      pair?.state === "succeeded" &&
      Number.isFinite(pair.currentRoundTripTime)
    )
      return pair.currentRoundTripTime * 1000;
  }
}
