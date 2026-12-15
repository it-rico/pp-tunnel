// Deliberately fragmented, byte-chunked TCP forwarder used by the soak test.
//
// On loopback a whole frame usually lands in one read, so `read_exact` never
// parks mid-header and the old cancellation bug cannot show itself. Cutting the
// stream into 97-byte chunks makes every 9-byte frame header straddle a chunk
// boundary ~9% of the time and keeps readers parked inside `read_exact`, which
// is exactly the state a `timeout(read_frame)` used to destroy.
//
//   node test/soak/proxy.js [listen] [upstream] [chunk]
const net = require('net');
const LISTEN = parseInt(process.argv[2] || '24434', 10);
const UP = parseInt(process.argv[3] || '24433', 10);
const CHUNK = parseInt(process.argv[4] || '97', 10);

async function pipe(src, dst) {
  try {
    for await (const b of src) {
      for (let i = 0; i < b.length; i += CHUNK) {
        const part = b.subarray(i, Math.min(i + CHUNK, b.length));
        if (!dst.write(part)) await new Promise((r) => dst.once('drain', r));
      }
    }
    dst.end();
  } catch (_) {
    dst.destroy();
  }
}

net
  .createServer((s) => {
    const u = net.connect(UP, '127.0.0.1');
    u.on('error', () => s.destroy());
    pipe(s, u);
    pipe(u, s);
  })
  .listen(LISTEN, '127.0.0.1', () => console.log(`proxy: 127.0.0.1:${LISTEN} -> 127.0.0.1:${UP} (chunk ${CHUNK}B)`));
