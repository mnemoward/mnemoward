#!/usr/bin/env node
// Mnemoward owner CLI. The agent never gets these commands (forget, grant, feed).
'use strict';
const V = require('./vault');

const [cmd, ...rest] = process.argv.slice(2);
const flags = {}, args = [];
for (let i = 0; i < rest.length; i++) {
  if (rest[i].startsWith('--')) flags[rest[i].slice(2)] = rest[i + 1] && !rest[i + 1].startsWith('--') ? rest[++i] : true;
  else args.push(rest[i]);
}
const when = (ts) => new Date(ts).toISOString().replace('T', ' ').slice(0, 19);
const die = (m) => { console.error('error: ' + m); process.exit(1); };

const help = `mnemoward owner CLI. Vault: ${V.DIR}
  init                                   create vault, log, 3 witnesses, 3 guardians (2 of 3)
  import <folder> [--tag X]              import .md and .txt (tag = folder name or --tag)
  list [--tag X]                         records: id, tags, title
  grant <agent> --scopes a,b [--max N] [--days D]   grant access to an agent
  revoke <agent>                         revoke access
  feed [--json]                          feed: who, what, why, when, denials, forgets
  forget <id>                            forget a record for good, print receipts
  verify <receipt.json> [--trust t.json] verify a receipt with public keys only
  confirm <id>                           finish a pending forget (guardian was offline, witnesses missing)
  guardians-connect                      after remote guardian servers ran init: learn keys, set peers
  guardians                              status of each guardian
  retry                                  deliver grant/revoke commands that waited for an offline guardian
  guardians-setup <n> <url>              setup file for a new guardian that will replace guardian n
  guardians-replace <n> <url>            after it ran init: move every record to new keys with the new guardian
Remote guardians: MNEMOWARD_LOG=<log url> MNEMOWARD_GUARDIANS=<url1>,<url2>,<url3> init`;

try {
  switch (cmd) {
    case 'init': {
      V.init();
      console.log('vault created: ' + V.DIR);
      console.log('public keys for receipt verification: ' + V.TRUST);
      break;
    }
    case 'import': {
      if (!args[0]) die('folder required');
      const r = V.withVault((ctx) => V.importDir(ctx, args[0], flags.tag));
      console.log(`import with tag "${r.tag}": added ${r.added.length}, already present ${r.skipped.length}`);
      break;
    }
    case 'list': {
      const rows = V.withVault((ctx) => [...ctx.index].filter(([, m]) => !flags.tag || m.tags.includes(flags.tag)));
      for (const [id, m] of rows) console.log(`${id}  [${m.tags.join(',')}]  ${m.title}${m.forgotten ? '  (forgotten)' : ''}`);
      console.log(`total: ${rows.length}`);
      break;
    }
    case 'grant': {
      if (!args[0] || !flags.scopes) die('usage: grant <agent> --scopes a,b');
      const r = V.withVault((ctx) => V.grant(ctx, args[0], String(flags.scopes).split(','), Number(flags.max || 50), Number(flags.days || 30)));
      console.log(`access granted: ${r.agent} -> [${r.scopes}] up to ${r.maxReads} reads, ${r.days} days`);
      if (r.pending.length) console.log(`pending on ${r.pending.join(', ')} (offline): run "retry" when it is back`);
      break;
    }
    case 'revoke': {
      const r = V.withVault((ctx) => V.revoke(ctx, args[0]));
      console.log(r.ok ? 'access revoked: ' + args[0] : 'error: ' + r.why);
      if (r.ok && r.pending.length) console.log(`pending on ${r.pending.join(', ')} (offline): run "retry" when it is back`);
      break;
    }
    case 'feed': {
      const f = V.withVault((ctx) => V.feed(ctx));
      if (flags.json) { console.log(JSON.stringify(f, null, 2)); break; }
      if (!f.ok) console.log('ALARM: ' + f.alarm);
      for (const r of f.rows) {
        const what = r.titles.join(', ');
        if (r.kind === 'forget') { console.log(`#${r.i}  ${when(r.ts)}  FORGET  ${what}`); continue; }
        const res = r.outcome ? (r.outcome.ok ? 'granted' : 'DENIED: ' + r.outcome.why) : 'outcome unknown';
        console.log(`#${r.i}  ${when(r.ts)}  ${r.who}  read: ${what}  purpose: "${r.purpose}"  ->  ${res}`);
      }
      for (const w of f.warnings) console.log('WARNING: ' + w);
      console.log(`log entries: ${f.size}`);
      break;
    }
    case 'forget': {
      if (!args[0]) die('id required');
      const r = V.withVault((ctx) => V.forget(ctx, args[0], flags.reason || 'owner request'));
      if (!r.ok && !r.receipts) die(r.why);
      console.log(`forgotten: ${args[0]}, leaf ${r.leaf}, receipts ${r.receipts} of 3, status: ${r.status}${r.complete ? '' : r.status === 'pending' ? ' (offline guardians)' : ' (waiting for all witnesses to cosign)'}`);
      console.log('log entries: ' + r.logIndexes.map((i) => '#' + i).join(', '));
      for (const f of r.files) console.log('receipt: ' + f);
      break;
    }
    case 'verify': {
      if (!args[0]) die('receipt file required');
      const r = V.verifyFile(args[0], flags.trust || V.TRUST);
      if (!r.ok) { console.log('INVALID: ' + r.why); process.exit(2); }
      if (r.kind === 'read') console.log(`read receipt valid: agent ${r.agent}, records ${r.ids.join(',')}, purpose "${r.purpose}", log #${r.index}, witness quorum met`);
      else console.log(`forget receipt valid: record ${r.id}, guardian ${r.guardian}, log #${r.index}`);
      break;
    }
    case 'confirm': {
      if (!args[0]) die('id required');
      const r = V.withVault((ctx) => V.confirmForget(ctx, args[0]));
      if (!r.ok && !r.receipts) die(r.why);
      console.log(`forget ${args[0]}: receipts ${r.receipts}, status: ${r.status}`);
      break;
    }
    case 'guardians-connect': {
      const r = V.withVault((ctx) => V.connectGuardians(ctx));
      for (const g of r) console.log(`${g.name}  ${g.url}  key ${g.pub.slice(0, 16)}...  records ${g.records}`);
      console.log('peers set on every guardian; setup files deleted');
      break;
    }
    case 'retry': {
      const r = V.withVault((ctx) => V.retryPending(ctx));
      for (const d of r.done) console.log('delivered: ' + d);
      for (const p of r.pending) console.log(`still pending: guardian${p.guardian} ${p.op} (${p.why || 'offline'})`);
      if (!r.done.length && !r.pending.length) console.log('nothing pending');
      break;
    }
    case 'guardians-setup': {
      if (!args[0] || !args[1]) die('usage: guardians-setup <n> <url>');
      const f = V.withVault((ctx) => V.guardianSetup(ctx, Number(args[0]), args[1]));
      console.log('setup file: ' + f);
      console.log('copy it to the new guardian machine only, run "guardian/server.js init <file>" there, then guardians-replace');
      break;
    }
    case 'guardians-replace': {
      if (!args[0] || !args[1]) die('usage: guardians-replace <n> <url>');
      const { RemoteGuardian } = require('../src/guardian');
      const r = V.withVault((ctx) => {
        const fresh = new RemoteGuardian({ url: args[1], index: Number(args[0]), owner: ctx.tg.owner, log: ctx.log });
        return V.replaceGuardian(ctx, Number(args[0]), fresh, { log: (m) => console.log(m) });
      });
      for (const [a, b] of r.moved) console.log(`${a} -> ${b}`);
      console.log(`old keys forgotten: ${r.forgets.filter((f) => f.ok).length} of ${r.forgets.length} (${[...new Set(r.forgets.map((f) => f.status))].join(', ')})`);
      console.log(r.regranted.length ? 'grants given again: ' + r.regranted.join(', ') : r.note);
      break;
    }
    case 'guardians': {
      const r = V.withVault((ctx) => V.guardianStatus(ctx));
      for (const g of r) console.log(`${g.name}  ${g.url || 'local'}  ${g.ok === false ? 'OFFLINE: ' + g.why : `records ${g.records}, forgotten ${(g.forgotten || []).length}, log synced to ${g.synced ?? '-'}`}`);
      break;
    }
    default: console.log(help);
  }
} catch (e) { die(e.message); }
