// Builds site/llms-full.txt from README.md and SPEC.md so the text for LLMs
// never drifts from the sources. Run: node site/build-llms.js
'use strict';
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8').trim();
const out = [
  '# Mnemoward: full text for language models',
  '',
  'Source: https://github.com/mnemoward/mnemoward. Generated from README.md, SPEC.md and AGENTS.md.',
  '',
  '---',
  '',
  read('README.md'),
  '',
  '---',
  '',
  read('SPEC.md'),
  '',
  '---',
  '',
  read('AGENTS.md'),
  '',
].join('\n');
fs.writeFileSync(path.join(__dirname, 'llms-full.txt'), out);
console.log('wrote site/llms-full.txt (' + out.length + ' bytes)');
