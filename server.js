/**
 * ARB SCANNER — Proxy Server
 * Handles Kalshi RSA-PSS signing + Odds API passthrough
 * Deploy to Railway. All secrets via environment variables.
 */

const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const https = require("https");

require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3001;

app.use(cors({ origin: "*" }));
app.use(express.json());

// ─── Load Keys from Environment ─────────────────────────────────────────────
// KALSHI_PRIVATE_KEY: full PEM string, newlines replaced with \n in Railway

const KALSHI_KEY_ID = process.env.KALSHI_KEY_ID;
const ODDS_API_KEY = process.env.ODDS_API_KEY;

let kalshiPrivateKey = null;

function loadKalshiKey() {
  try {
    const raw = process.env.KALSHI_PRIVATE_KEY;
    if (!raw) throw new Error("KALSHI_PRIVATE_KEY env var not set");
    // Railway stores multiline values with literal \n — normalize both cases
    const pem = raw.replace(/\\n/g, "\n");
    kalshiPrivateKey = crypto.createPrivateKey(pem);
    console.log("✓ Kalshi private key loaded from environment");
  } catch (err) {
    console.error("✗ Could not load Kalshi private key:", err.message);
  }
}

loadKalshiKey();

// ─── Kalshi Request Signing ──────────────────────────────────────────────────

function signKalshiRequest(method, kalshiPath) {
  const timestamp = Date.now().toString();
  const pathToSign = kalshiPath.split("?")[0];
  const message = timestamp + method.toUpperCase() + pathToSign;

  const signature = crypto.sign("sha256", Buffer.from(message), {
    key: kalshiPrivateKey,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
  });

  return {
    "KALSHI-ACCESS-KEY": KALSHI_KEY_ID,
    "KALSHI-ACCESS-TIMESTAMP": timestamp,
    "KALSHI-ACCESS-SIGNATURE": signature.toString("base64"),
    "Content-Type": "application/json",
  };
}

// ─── HTTPS Fetcher ───────────────────────────────────────────────────────────

function httpsGet(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const req = https.request(
      {
        hostname: parsed.hostname,
        path: parsed.pathname + parsed.search,
        method: "GET",
        headers,
      },
      (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          try {
            resolve({ status: res.statusCode, body: JSON.parse(data) });
          } catch {
            resolve({ status: res.statusCode, body: data });
          }
        });
      }
    );
    req.on("error", reject);
    req.end();
  });
}

// ─── Routes ──────────────────────────────────────────────────────────────────

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    kalshiKeyLoaded: !!kalshiPrivateKey,
    kalshiKeyId: KALSHI_KEY_ID ? KALSHI_KEY_ID.slice(0, 8) + "..." : "not set",
    oddsApiKey: ODDS_API_KEY ? ODDS_API_KEY.slice(0, 6) + "..." : "not set",
  });
});

// /kalshi/* → https://trading-api.kalshi.com/trade-api/v2/*
app.get("/kalshi/*", async (req, res) => {
  if (!kalshiPrivateKey || !KALSHI_KEY_ID) {
    return res.status(500).json({ error: "Kalshi key not configured" });
  }
  const kalshiPath = "/trade-api/v2/" + req.params[0];
  const query = new URLSearchParams(req.query).toString();
  const fullPath = kalshiPath + (query ? `?${query}` : "");
  const url = `https://trading-api.kalshi.com${fullPath}`;
  try {
    const result = await httpsGet(url, signKalshiRequest("GET", kalshiPath));
    res.status(result.status).json(result.body);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// /odds/* → https://api.the-odds-api.com/v4/*
app.get("/odds/*", async (req, res) => {
  if (!ODDS_API_KEY) {
    return res.status(500).json({ error: "ODDS_API_KEY not set" });
  }
  const query = new URLSearchParams({ ...req.query, apiKey: ODDS_API_KEY }).toString();
  const url = `https://api.the-odds-api.com/v4/${req.params[0]}?${query}`;
  try {
    const result = await httpsGet(url);
    res.status(result.status).json(result.body);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─── Start ───────────────────────────────────────────────────────────────────

app.listen(PORT, () => {
  console.log(`
╔══════════════════════════════════════╗
║     ARB SCANNER PROXY — LIVE         ║
╠══════════════════════════════════════╣
║  Port: ${PORT}                           ║
║  Kalshi key: ${kalshiPrivateKey ? "LOADED ✓" : "MISSING ✗"}              ║
╚══════════════════════════════════════╝
  `);
});
