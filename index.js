// index.js
require('dotenv').config();
const express = require('express');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 4000;
const DEVVIO_API_KEY = process.env.DEVVIO_API_KEY;
const DEVVIO_BASE_URL = process.env.DEVVIO_BASE_URL || 'https://devve.testnet.devvio.com';
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'http://localhost:5173';

app.use(cors({
  origin: FRONTEND_ORIGIN,
  credentials: true,
}));

// helper: check devvio response
function checkDevvioResponse(res) {
  if (res.status !== 200) {
    return { ok: false, error: `HTTP ${res.status}: ${res.data || res.statusText}` };
  }
  const body = res.data;
  if (body && body.code && body.code !== 4030) {
    return { ok: false, error: body.message || JSON.stringify(body) };
  }
  return { ok: true, body };
}

// ROUTES

// 1) Register (proxy)
app.post('/api/register', async (req, res) => {
  try {
    const { username, password, email, fullName } = req.body;
    const payload = { username, password, email, fullName, apikey: DEVVIO_API_KEY };
    const r = await axios.post(`${DEVVIO_BASE_URL}/auth/register`, payload);
    const checked = checkDevvioResponse(r);
    if (!checked.ok) return res.status(400).json({ error: checked.error });
    return res.json(checked.body);
  } catch (err) {
    console.error(err?.response?.data || err.message);
    return res.status(500).json({ error: err?.response?.data || err.message });
  }
});

// 2) Confirm (proxy)
app.post('/api/confirm', async (req, res) => {
  try {
    const { username, code } = req.body;
    const payload = { username, verifyCode: code, apikey: DEVVIO_API_KEY };
    const r = await axios.post(`${DEVVIO_BASE_URL}/auth/confirmSignUp`, payload);
    const checked = checkDevvioResponse(r);
    if (!checked.ok) return res.status(400).json({ error: checked.error });
    return res.json(checked.body);
  } catch (err) {
    console.error(err?.response?.data || err.message);
    return res.status(500).json({ error: err?.response?.data || err.message });
  }
});

// 3) Login (proxy, then create our JWT)
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const payload = { username, password, apikey: DEVVIO_API_KEY };
    const r = await axios.post(`${DEVVIO_BASE_URL}/auth/login`, payload);
    const checked = checkDevvioResponse(r);
    if (!checked.ok) return res.status(401).json({ error: checked.error });

    // checked.body contains login response incl. accessToken, pub, etc.
    const devvio = checked.body;

    // create our own JWT to manage session
    const tokenPayload = {
      username: devvio.username,
      pub: devvio.pub,
      devvioAccessToken: devvio.accessToken // we store the DevvE access token encrypted or as-is (consider encrypt in prod)
    };

    const ourToken = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '1h' });

    return res.json({ ...devvio, sessionToken: ourToken });
  } catch (err) {
    console.error(err?.response?.data || err.message);
    return res.status(500).json({ error: err?.response?.data || err.message });
  }
});

// auth middleware (verifies our JWT)
function requireAuth(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return res.status(401).json({ error: 'Missing auth token' });
  const token = auth.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid auth token' });
  }
}

// 4) Create Asset (use DevvE /core/asset/create)
app.post('/api/create-asset', requireAuth, async (req, res) => {
  try {
    const { coinId, amount, clientId } = req.body;
    const client = clientId || `cli_${Date.now()}`;
    // checksum = sha256(coinId + apiKey + amount + clientId)
    const crypto = require('crypto');
    const combined = `${coinId}${DEVVIO_API_KEY}${amount}${client}`;
    const checksum = crypto.createHash('sha256').update(combined).digest('hex');

    const payload = {
      coinId: String(coinId),
      amount: String(amount),
      clientId: client,
      checksum,
      apikey: DEVVIO_API_KEY
    };

    const headers = { Authorization: `Bearer ${req.user.devvioAccessToken}` };

    const r = await axios.post(`${DEVVIO_BASE_URL}/core/asset/create`, payload, { headers });
    const checked = checkDevvioResponse(r);
    if (!checked.ok) return res.status(400).json({ error: checked.error });
    return res.json(checked.body);
  } catch (err) {
    console.error(err?.response?.data || err.message);
    return res.status(500).json({ error: err?.response?.data || err.message });
  }
});

// 5) Check Balance
app.post('/api/balance', requireAuth, async (req, res) => {
  try {
    const { coinId } = req.body;
    const payload = { coinIds: [String(coinId)], apikey: DEVVIO_API_KEY };
    const headers = { Authorization: `Bearer ${req.user.devvioAccessToken}` };
    const r = await axios.post(`${DEVVIO_BASE_URL}/core/wallet/balances`, payload, { headers });
    const checked = checkDevvioResponse(r);
    if (!checked.ok) return res.status(400).json({ error: checked.error });
    return res.json(checked.body);
  } catch (err) {
    console.error(err?.response?.data || err.message);
    return res.status(500).json({ error: err?.response?.data || err.message });
  }
});

// 6) Transfer (proxy) -- defaulting to /core/asset/transfer
// NOTE: confirm the exact DevvE transfer endpoint in their docs; update path if needed.
app.post('/api/transfer', requireAuth, async (req, res) => {
  try {
    const { toPub, coinId, amount, clientId } = req.body;
    const client = clientId || `cli_${Date.now()}`;
    // many transfer implementations require checksum or other fields; adjust as needed
    const payload = {
      coinId: String(coinId),
      amount: String(amount),
      toPub,
      clientId: client,
      apikey: DEVVIO_API_KEY,
    };
    const headers = { Authorization: `Bearer ${req.user.devvioAccessToken}` };

    // DEFAULT PATH - change if your DevvE docs specify a different path
    const r = await axios.post(`${DEVVIO_BASE_URL}/core/asset/transfer`, payload, { headers });
    const checked = checkDevvioResponse(r);
    if (!checked.ok) return res.status(400).json({ error: checked.error });
    return res.json(checked.body);
  } catch (err) {
    console.error(err?.response?.data || err.message);
    return res.status(500).json({ error: err?.response?.data || err.message });
  }
});


app.get("/", (req, res) => {
  res.send("🚀 Backend API is running...");
});

app.listen(PORT, () => {
  console.log(`🚀 Backend running on port ${PORT}`);
  console.log(`🌍 Live URL: ${process.env.RENDER_EXTERNAL_URL || 'http://localhost:' + PORT}`);
});

