// INTENTIONALLY VULNERABLE TEST FIXTURE - DO NOT DEPLOY TO PRODUCTION.
// This file is part of an authorized security-scanner test target.

const express = require('express');
const cookieParser = require('cookie-parser');

const api = require('./routes/api');

const app = express();

// Body + cookie parsing. cookie-parser is REQUIRED so req.cookies works,
// which the SCA vulnerability in routes/api.js (/profile) depends on.
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// Mount the (deliberately vulnerable) API routes at /api.
app.use('/api', api);

app.get('/', (req, res) => {
  res.send('Intentionally-vulnerable Express test fixture. See README.md.');
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`vuln-express-fixture listening on http://localhost:${PORT}`);
});

module.exports = app;
