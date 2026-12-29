'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { spawn } = require('node:child_process');

async function main() {
  console.log('NODE_OK', process.arch, process.platform);
  assert.strictEqual(process.platform, 'dinoforge');
  assert.ok(process.arch === 'arm64' || process.arch === 'x64');

  // 1. Exercise V8 W^X JIT (Sparkplug/Maglev/TurboFan) via hot arithmetic loop
  function hotSum(n) {
    let acc = 0;
    for (let i = 0; i < n; i++) {
      acc = (acc + (i * 3) ^ (i >>> 1)) | 0;
    }
    return acc;
  }
  const j0 = hotSum(50000);
  const j1 = hotSum(50000);
  assert.strictEqual(j0, j1);
  console.log('V8_WX_JIT_OK', j0);

  // 2. Async fs promises
  const testFile = '/tmp/node_fs_test.txt';
  await fs.promises.mkdir('/tmp', { recursive: true });
  await fs.promises.writeFile(testFile, 'DinoForgeOS-Node22', 'utf8');
  const got = await fs.promises.readFile(testFile, 'utf8');
  assert.strictEqual(got, 'DinoForgeOS-Node22');
  await fs.promises.unlink(testFile);
  console.log('ASYNC_FS_OK');

  // 3. Load compiled N-API addon via ld-dino.so dlopen
  const addonPath = fs.existsSync('/lib/test_napi.node')
    ? '/lib/test_napi.node'
    : path.resolve(__dirname, 'test_napi.node');
  const addon = require(addonPath);
  assert.strictEqual(addon.hello(), 'NAPI_DINOFORGE_OK');
  assert.strictEqual(addon.add(19, 23), 42);
  console.log('NAPI_DLOPEN_OK', addon.hello(), addon.add(19, 23));

  // 4. Async HTTP server + client over AF_UNIX IPC socket + epoll
  const httpSock = '/tmp/dino_http.sock';
  try { fs.unlinkSync(httpSock); } catch {}
  await new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('DINO_HTTP_OK');
    });
    server.on('error', reject);
    server.listen(httpSock, () => {
      http.get({ socketPath: httpSock, path: '/ping' }, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => { body += chunk; });
        res.on('end', () => {
          server.close(() => {
            try { fs.unlinkSync(httpSock); } catch {}
            try {
              assert.strictEqual(res.statusCode, 200);
              assert.strictEqual(body, 'DINO_HTTP_OK');
              console.log('ASYNC_HTTP_OK', body);
              resolve();
            } catch (e) {
              reject(e);
            }
          });
        });
      }).on('error', reject);
    });
  });

  // 5. Zero-fork child_process.spawn
  await new Promise((resolve, reject) => {
    const child = spawn('/bin/node', ['-e', "console.log('CHILD_OK', process.platform)"], {
      stdio: 'ignore',
    });
    child.on('error', reject);
    child.on('exit', (code) => {
      try {
        assert.strictEqual(code, 0);
        console.log('CHILD_PROCESS_SPAWN_OK', code);
        resolve();
      } catch (e) {
        reject(e);
      }
    });
  });

  console.log('NODE_QEMU_SUITE_PASSED');
}

main().catch((err) => {
  console.error('NODE_QEMU_SUITE_FAILED:', err);
  process.exit(1);
});
