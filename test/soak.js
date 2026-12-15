// Soak test for ptun: pushes big bodies through the tunnel and verifies the
// target service received every byte (the "request body ended before
// Content-Length bytes arrived" failure mode).
//
//   node soak.js serve            # target HTTP service on 127.0.0.1:25099
//   node soak.js client [n] [mb]  # n POSTs of mb MB each via 127.0.0.1:25001
const http = require('http');

if (process.argv[2] === 'serve') {
  http.createServer((req, res) => {
    let got = 0;
    req.on('data', (c) => (got += c.length));
    req.on('end', () => {
      const want = parseInt(req.headers['content-length'] || '0', 10);
      const ok = got === want;
      console.log(`serve: got ${got}/${want} ${ok ? 'OK' : 'TRUNCATED'}`);
      res.writeHead(ok ? 200 : 400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok, got, want }));
    });
    req.on('aborted', () => console.log('serve: ABORTED (body cut short)'));
  }).listen(25099, '127.0.0.1', () => console.log('serve: up on 25099'));
  process.on('uncaughtException', (e) => console.log('serve: parse error:', e.message));
} else {
  const n = parseInt(process.argv[3] || '10', 10);
  const mb = parseFloat(process.argv[4] || '1');
  const body = 'x'.repeat(Math.round(mb * 1024 * 1024));
  let i = 0, bad = 0, shown = 0;
  const t0 = Date.now();
  const deadline = t0 + parseInt(process.env.SOAK_SECONDS || '60', 10) * 1000;
  function one() {
    return new Promise((resolve) => {
      const t = Date.now();
      const req = http.request(
        { host: '127.0.0.1', port: 25001, method: 'POST', path: '/soak', headers: { 'content-length': Buffer.byteLength(body), 'content-type': 'text/plain' } },
        (res) => {
          let buf = '';
          res.on('data', (c) => (buf += c));
          res.on('end', () => {
            i++;
            let j = {};
            try { j = JSON.parse(buf); } catch (_) {}
            const ok = res.statusCode === 200 && j.ok;
            if (!ok) {
              bad++;
              if (shown++ < 12) console.log(`client: FAIL #${i} status=${res.statusCode} got=${j.got}/${j.want} ${Date.now() - t}ms`);
            } else if (i % 10 === 0) console.log(`client: ok #${i} (${j.got} bytes, ${Date.now() - t}ms)`);
            resolve();
          });
        });
      req.on('error', (e) => {
        i++;
        bad++;
        if (shown++ < 12) console.log(`client: ERROR #${i} ${e.message} (after ${Date.now() - t}ms)`);
        resolve();
      });
      req.write(body);
      req.end();
    });
  }
  (async () => {
    while (Date.now() < deadline) {
      await one();
      await new Promise((r) => setTimeout(r, parseInt(process.env.SOAK_GAP_MS || '200', 10)));
    }
    console.log(`client: done, ${i} requests, ${bad} bad`);
    process.exit(bad ? 1 : 0);
  })();
}
