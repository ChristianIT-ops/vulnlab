const express = require('express');
const morgan = require('morgan');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const _ = require('lodash');
const path = require('path');
const dotenv = require('dotenv');

// FIX 1: Load secrets from environment variables, not hardcoded
dotenv.config();
const JWT_SECRET = process.env.JWT_SECRET;
const DB_PASSWORD = process.env.DB_PASSWORD;
const API_KEY = process.env.API_KEY;

const app = express();

// FIX 2: Use minimal logging format - don't log sensitive data
app.use(morgan('tiny'));

// FIX 3: Add request size limit to prevent DoS
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// FIX 4: Remove wildcard CORS - restrict to known origins
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', 'https://yourdomain.com');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  next();
});

// FIX 5: Health endpoint shows status only - no secrets
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// FIX 6: Strict equality and no secret in response
app.get('/admin', (req, res) => {
  const token = req.headers['x-admin-token'];
  if (token === process.env.ADMIN_TOKEN) {
    return res.json({ message: 'Welcome admin' });
  }
  res.status(403).json({ error: 'Forbidden' });
});

// FIX 7: JWT with algorithm explicitly enforced
app.get('/profile', (req, res) => {
  const token = req.headers['authorization'];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    res.json({ user: decoded });
  } catch (err) {
    res.status(401).json({ error: 'Invalid token' });
  }
});

// FIX 8: SSRF prevention - block internal URLs
app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  if (!url) return res.status(400).json({ error: 'URL required' });
  
  const blocked = ['localhost', '127.0.0.1', '169.254.169.254', '0.0.0.0'];
  const isBlocked = blocked.some(b => url.includes(b));
  if (isBlocked) {
    return res.status(403).json({ error: 'URL not allowed' });
  }

  try {
    const response = await axios.get(url);
    res.json({ data: response.data });
  } catch (err) {
    res.status(500).json({ error: 'Fetch failed' });
  }
});

// FIX 9: Prototype pollution prevention - validate input
app.post('/merge', (req, res) => {
  const userInput = req.body;
  if (typeof userInput !== 'object' || Array.isArray(userInput)) {
    return res.status(400).json({ error: 'Invalid input' });
  }
  const config = Object.create(null);
  const merged = _.merge(config, userInput);
  res.json({ merged });
});

// FIX 10: Generic error handler - no stack traces exposed
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Internal server error' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`vulnlab running on port ${PORT}`);
  // FIX: Never log secrets on startup
});
