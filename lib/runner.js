// Code-execution sink for the chain (separate module so the chain spans files).
// INTENTIONALLY VULNERABLE TEST FIXTURE - DO NOT DEPLOY.
const vm = require('vm');

// The `code` passed here is the body fetched from an attacker-controlled URL in
// routes/api.js /fetch (SSRF source). Executing it is the dangerous SINK.
function run(code) {
  // CHAIN step 2/2 (code execution -> RCE) — sink in lib/runner.js
  const sandbox = {};
  vm.runInNewContext(code, sandbox);
  return sandbox;
}

module.exports = { run };
