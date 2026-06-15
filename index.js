const express = require('express');
const morgan = require('morgan');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const _ = require('lodash');
const fileUpload = require('express-fileupload');
const ejs = require('ejs');
const path = require('path');

const app = express();

// BUG 1: Secret hardcoded directly in source code
const JWT_SECRET = 'supersecret123';
const DB_PASSWORD = 'admin1234';
const API_KEY = 'sk-prod-abc123xyz789-REAL-KEY';

// BUG 2: Verbose logging exposes internals
app.use(morgan('combined'));

// BUG 3: No request size limit - DoS risk
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// BUG 4: File upload with no restrictions
app.use(fileUpload());

// BUG 5: CORS wildcard - any origin allowed
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', '*');
  res.setHeader('Access-Control-Allow-Headers', '*');
  next();
});

// BUG 6: Health endpoint leaks sensitive config
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    dbPassword: DB_PASSWORD,
    apiKey: API_KEY,
    jwtSecret: JWT_SECRET,
    environment: process.env,
  });
});

// BUG 7: Auth bypass using loose equality
app.get('/admin', (req, res) => {
  const token = req.headers['x-admin-token'];
  if (token == 0) {
    return res.json({ message: 'Welcome admin', secret: JWT_SECRET });
  }
  res.status(403).json({ error: 'Forbidden' });
});

// BUG 8: JWT with no algorithm enforcement - algorithm confusion attack
app.get('/profile', (req, res) => {
  const token = req.headers['authorization'];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    res.json({ user: decoded });
  } catch (err) {
    res.status(401).json({ error: 'Invalid token', detail: err.message });
  }
});

// BUG 9: SSRF - user controls the URL that the server fetches
app.get('/fetch', async (req, res) => {
  const url = req.query.url;
  try {
    const response = await axios.get(url);
    res.json({ data: response.data });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// BUG 10: Prototype pollution via lodash merge with user input
app.post('/merge', (req, res) => {
  const userInput = req.body;
  const config = {};
  _.merge(config, userInput);
  res.json({ merged: config });
});

// BUG 11: Path traversal - user controls file path
app.get('/file', (req, res) => {
  const filename = req.query.name;
  const filepath = path.join(__dirname, 'uploads', filename);
  res.sendFile(filepath);
});

// BUG 12: EJS template injection via user input
app.get('/render', (req, res) => {
  const template = req.query.template;
  const rendered = ejs.render(template);
  res.send(rendered);
});

// BUG 13: File upload with no validation - allows any file type
app.post('/upload', (req, res) => {
  if (!req.files || !req.files.file) {
    return res.status(400).json({ error: 'No file uploaded' });
  }
  const file = req.files.file;
  const uploadPath = path.join(__dirname, 'uploads', file.name);
  file.mv(uploadPath, (err) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: 'File uploaded', path: uploadPath });
  });
});

// BUG 14: Stack trace exposed to client on errors
app.use((err, req, res, next) => {
  res.status(500).json({
    error: err.message,
    stack: err.stack,
  });
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`vulnlab running on port ${PORT}`);
  console.log(`JWT Secret: ${JWT_SECRET}`);
  console.log(`DB Password: ${DB_PASSWORD}`);
});
