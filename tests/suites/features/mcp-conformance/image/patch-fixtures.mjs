// SPDX-License-Identifier: Apache-2.0

// Patches the pinned upstream reference clients for fixture drift tracked in
// modelcontextprotocol/conformance#345: the clients advertise
// `elicitation.form.applyDefaults`, and the everything-client accepts the
// canonical `elicitation-sep1034-client-defaults` scenario name. Remove this
// file when the Dockerfile's CONFORMANCE_REF includes those fixes.
//
// Usage: node patch-fixtures.mjs <conformance checkout>

import fs from 'node:fs';
import path from 'node:path';

const root = process.argv[2];

function rewrite(file, rewriter) {
  const target = path.join(root, file);
  const source = fs.readFileSync(target, 'utf8');
  const next = rewriter(source, file);
  if (next !== source) {
    fs.writeFileSync(target, next);
    console.error(`Patched upstream MCP conformance fixture: ${file}`);
  }
}

function patchApplyDefaults(source, file) {
  if (/elicitation:\s*{\s*form:\s*{\s*applyDefaults:\s*true\s*}\s*}/m.test(source)) {
    return source;
  }
  const broken = /elicitation:\s*{\s*applyDefaults:\s*true\s*}/m;
  if (!broken.test(source)) {
    throw new Error(`${file}: could not find the known elicitation defaults fixture`);
  }
  return source.replace(broken, 'elicitation: { form: { applyDefaults: true } }');
}

rewrite('examples/clients/typescript/everything-client.ts', (source, file) => {
  const next = patchApplyDefaults(source, file);
  if (next.includes('elicitation-sep1034-client-defaults')) {
    return next;
  }
  const oldRegistration = "registerScenario('elicitation-defaults', runElicitationDefaultsClient);";
  if (!next.includes(oldRegistration)) {
    throw new Error(`${file}: could not find the known elicitation scenario registration`);
  }
  return next.replace(
    oldRegistration,
    "registerScenarios(['elicitation-defaults', 'elicitation-sep1034-client-defaults'], runElicitationDefaultsClient);",
  );
});

rewrite('examples/clients/typescript/elicitation-defaults-test.ts', patchApplyDefaults);
