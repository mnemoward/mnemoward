// Three guardian servers as separate processes over HTTP, against the public
// log. Needs MNEMOWARD_LOG (and MNEMOWARD_LOG_TOKEN to write); skipped otherwise.
//   MNEMOWARD_LOG=https://mnemoward.org/log/dev MNEMOWARD_LOG_TOKEN=... node test_guardian_http.js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, execFileSync } = require('child_process');

if (!process.env.MNEMOWARD_LOG || !process.env.MNEMOWARD_LOG_TOKEN) { console.log('skipped: set MNEMOWARD_LOG and MNEMOWARD_LOG_TOKEN'); process.exit(0); }

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mw-guardians-'));
const vault = path.join(root, 'vault');
process.env.MNEMOWARD_VAULT = vault;
const ports = [17801, 17802, 17803, 17804];
const urls = ports.slice(0, 3).map((p) => `http://127.0.0.1:${p}`);
const procs = new Map();
let checks = 0, failures = 0;
const ok = (label, cond, detail = '') => { checks++; if (!cond) failures++; console.log(cond ? 'OK  ' : 'FAIL', label, detail ? '-> ' + detail : ''); };
const env = { ...process.env, MNEMOWARD_VAULT: vault, MNEMOWARD_GUARDIANS: urls.join(',') };
const cli = (...a) => execFileSync(process.execPath, [path.join(__dirname, 'mcp/cli.js'), ...a], { env, encoding: 'utf8' });
const gdir = (i) => path.join(root, 'g' + i);
const startG = (i) => new Promise((res, rej) => {
  const p = spawn(process.execPath, [path.join(__dirname, 'guardian/server.js'), 'serve'],
    { env: { ...process.env, MNEMOWARD_GUARDIAN_DIR: gdir(i), PORT: String(ports[i - 1]) }, stdio: ['ignore', 'pipe', 'pipe'] });
  procs.set(i, p);
  p.stdout.on('data', (d) => { if (/ on http/.test(String(d))) res(); });
  p.stderr.on('data', (d) => rej(new Error(String(d))));
});
const stopG = (i) => new Promise((res) => { const p = procs.get(i); if (!p) return res(); p.on('exit', res); p.kill(); procs.delete(i); });

(async () => {
  try {
    cli('init');
    for (const i of [1, 2, 3]) {
      const setup = path.join(vault, 'guardian-setup', `guardian${i}.json`);
      execFileSync(process.execPath, [path.join(__dirname, 'guardian/server.js'), 'init', setup], { env: { ...process.env, MNEMOWARD_GUARDIAN_DIR: gdir(i) } });
      ok(`guardian ${i} state is private (0600)`, (fs.statSync(path.join(gdir(i), 'state.json')).mode & 0o777) === 0o600);
    }
    await Promise.all([1, 2, 3].map(startG));
    console.log(cli('guardians-connect').trim());
    ok('setup files with the audit key are deleted', !fs.existsSync(path.join(vault, 'guardian-setup')));

    const docs = path.join(root, 'docs'); fs.mkdirSync(docs);
    fs.writeFileSync(path.join(docs, 'pressure.md'), 'BP 128/82, trend flat.');
    fs.writeFileSync(path.join(docs, 'diary.md'), 'Slept badly.');
    cli('import', docs, '--tag', 'health');
    const st = JSON.parse(fs.readFileSync(path.join(vault, 'state.json'), 'utf8'));
    const ids = Object.fromEntries(st.index.map(([id, m]) => [m.title, id]));
    const g2state = fs.readFileSync(path.join(gdir(2), 'state.json'), 'utf8');
    ok('guardian holds no plaintext, only its encrypted share', !g2state.includes('BP 128') && !g2state.includes('Slept'));
    ok('owner vault holds no share keys of remote guardians', !JSON.stringify(st.tg).includes('"keys"'));
    cli('grant', 'doctor', '--scopes', 'health', '--max', '10', '--days', '1');

    const V = require('./mcp/vault');
    const read = (id, purpose) => V.withVault((ctx) => V.read(ctx, 'doctor', [id], purpose));
    let r = read(ids['pressure.md'], 'check trend');
    ok('read through three guardian servers', r.ok && r.data[ids['pressure.md']].startsWith('BP 128'), r.ok ? `log #${r.summary.logIndex}` : r.why);

    await stopG(3);
    let f = V.withVault((ctx) => V.forget(ctx, ids['pressure.md'], 'owner request'));
    ok('forget with guardian 3 down is pending', f.status === 'pending' && f.receipts === 2, f.status);
    r = read(ids['pressure.md'], 'one more look');
    ok('read after forget refused with guardian 3 down', !r.ok, r.why);
    await startG(3);
    r = read(ids['pressure.md'], 'again');
    ok('guardian 3 back: syncs the forget from the log and refuses', !r.ok && /forgotten/.test(r.why), r.why);
    f = V.withVault((ctx) => V.confirmForget(ctx, ids['pressure.md']));
    ok('confirm collects guardian 3 statement: complete', f.status === 'complete' && f.receipts === 3, f.status);
    const verified = f.files.map((x) => V.verifyFile(x));
    ok('all three forget receipts verify with public keys', verified.every((v) => v.ok), verified.map((v) => v.why).join(';'));

    const feed = V.withVault((ctx) => V.feed(ctx));
    ok('owner feed shows the reads and the forget', feed.rows.some((x) => x.kind === 'forget') && feed.rows.filter((x) => x.kind !== 'forget').length >= 3);
    const gs = V.withVault((ctx) => V.guardianStatus(ctx));
    ok('every guardian reports the record as forgotten', gs.every((g) => (g.forgotten || []).includes(ids['pressure.md'])));

    // Replace guardian 3 with a new server (process 4, same index 3).
    const setup4 = cli('guardians-setup', '3', 'http://127.0.0.1:17804').match(/setup file: (.*)/)[1];
    execFileSync(process.execPath, [path.join(__dirname, 'guardian/server.js'), 'init', setup4], { env: { ...process.env, MNEMOWARD_GUARDIAN_DIR: gdir(4) } });
    await startG(4);
    const out = cli('guardians-replace', '3', 'http://127.0.0.1:17804');
    ok('replace moved the live record and gave the grant again', /old keys forgotten: 1 of 1 \(complete\)/.test(out) && /grants given again: doctor/.test(out), out.trim().split('\n').slice(-2).join(' | '));
    const nid = out.match(new RegExp(ids['diary.md'] + ' -> (\\S+)'))[1];
    await stopG(3);
    r = read(nid, 'after the move, old guardian 3 gone');
    ok('read works with guardians 1, 2 and the new one, old 3 stopped', r.ok && r.data[nid] === 'Slept badly.', r.why);
    r = read(ids['diary.md'], 'old id');
    ok('old id refused', !r.ok, r.why);
    await stopG(1);
    r = read(nid, 'guardian 1 down');
    ok('new guardian really serves: read with guardian 2 and the new one only', r.ok, r.why);
  } catch (e) { failures++; console.log('FAIL exception:', e.message); }
  finally {
    for (const i of [...procs.keys()]) await stopG(i);
    fs.rmSync(root, { recursive: true, force: true });
    console.log(`\n${checks} checks, ${failures} failures`);
    process.exit(failures ? 1 : 0);
  }
})();
