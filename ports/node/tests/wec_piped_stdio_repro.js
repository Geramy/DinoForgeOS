'use strict';

const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const { spawn } = require('node:child_process');

if (process.argv[2] === '--child') {
  console.log('CHILD_START pid=' + process.pid + ' stdin_fd0_readable=' + process.stdin.readable);
  process.stderr.write('CHILD_STDERR_LINE\n');
  const sock = '/tmp/wec_child.sock';
  try { fs.unlinkSync(sock); } catch {}
  const srv = http.createServer((req, res) => {
    res.writeHead(200);
    res.end('OK');
  });
  srv.listen(sock, () => {
    console.log('CHILD_LISTENING ' + sock);
    if (process.argv[3] === '--exit-fast') {
      srv.close(() => process.exit(0));
    }
  });
  // Keep alive briefly unless told to exit
  if (process.argv[3] !== '--exit-fast') {
    setTimeout(() => {
      console.log('CHILD_TIMEOUT_EXIT');
      srv.close(() => process.exit(0));
    }, 3000);
  }
} else {
  async function runCase(name, stdio) {
    console.log('CASE_BEGIN', name);
    const out = [];
    const err = [];
    await new Promise((resolve, reject) => {
      const child = spawn('/bin/node', [__filename, '--child', '--exit-fast'], {
        stdio,
      });
      if (child.stdout) {
        child.stdout.setEncoding('utf8');
        child.stdout.on('data', (d) => out.push(d));
      }
      if (child.stderr) {
        child.stderr.setEncoding('utf8');
        child.stderr.on('data', (d) => err.push(d));
      }
      child.on('error', reject);
      child.on('close', (code, sig) => {
        console.log('CASE_CLOSE', name, 'code=' + code, 'sig=' + sig,
          'out=' + JSON.stringify(out.join('')),
          'err=' + JSON.stringify(err.join('')));
        assert.strictEqual(code, 0);
        resolve();
      });
    });
  }

  (async () => {
    await runCase('inherit', 'inherit');
    await runCase('ignore_pipe_pipe', ['ignore', 'pipe', 'pipe']);
    await runCase('pipe_pipe_pipe', ['pipe', 'pipe', 'pipe']);
    console.log('WEC_REPRO_ALL_OK');
  })().catch((e) => {
    console.error('WEC_REPRO_ERR', e);
    process.exit(1);
  });
}
