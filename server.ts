import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const SERVER_BUILD_ID = process.env.APP_BUILD_ID || String(Date.now());
process.env.APP_BUILD_ID = SERVER_BUILD_ID;

const cleanText = (value: unknown, max = 160): string =>
  String(value ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .trim()
    .slice(0, max);

const cleanDigits = (value: unknown, max = 24): string =>
  String(value ?? '')
    .replace(/\D+/g, '')
    .slice(0, max);

const cleanNumber = (value: unknown, min = 0, max = 1_000_000_000): number => {
  const num = Number(value);
  if (!Number.isFinite(num)) return min;
  return Math.min(max, Math.max(min, Math.floor(num)));
};

const fmtIQD = (n: number): string => `${Math.floor(n).toLocaleString('en-US')} IQD`;

// Light in-memory per-IP rate limit to protect the notification route
const rateMap = new Map<string, number[]>();
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQUESTS = 30;

function isRateLimited(ip: string): boolean {
  const now = Date.now();
  const timestamps = (rateMap.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (timestamps.length >= RATE_MAX_REQUESTS) {
    rateMap.set(ip, timestamps);
    return true;
  }
  timestamps.push(now);
  rateMap.set(ip, timestamps);
  return false;
}

const TOKEN_RE = /^\d{6,15}:[A-Za-z0-9_-]{25,}$/;
const CHAT_ID_RE = /^-?\d{5,20}$/;
const RUNTIME_TG_PATH = path.resolve(__dirname, '.telegram-runtime.json');

interface RuntimeTelegramConfig {
  token?: string;
  chatId?: string;
  botUsername?: string;
  adminPinHash?: string;
  updatedAt?: number;
}

const configRateMap = new Map<string, number[]>();
function isConfigRateLimited(ip: string): boolean {
  const now = Date.now();
  const timestamps = (configRateMap.get(ip) || []).filter((t) => now - t < 60_000);
  if (timestamps.length >= 6) {
    configRateMap.set(ip, timestamps);
    return true;
  }
  timestamps.push(now);
  configRateMap.set(ip, timestamps);
  return false;
}

function hashAdminPin(pin: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(pin, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyAdminPin(pin: string, storedHash: string): boolean {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, hex] = parts;
  if (!salt || !hex) return false;
  try {
    const expected = Buffer.from(hex, 'hex');
    const actual = crypto.scryptSync(pin, salt, expected.length);
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

function verifyEnvPasscode(pin: string): boolean {
  const envPass = String(process.env.ADMIN_PANEL_PASSCODE || '').trim();
  if (!envPass) return false;
  const a = Buffer.from(pin, 'utf8');
  const b = Buffer.from(envPass, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function readRuntimeTelegramConfig(): RuntimeTelegramConfig {
  try {
    if (!fs.existsSync(RUNTIME_TG_PATH)) return {};
    const raw = fs.readFileSync(RUNTIME_TG_PATH, 'utf8');
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object') return {};
    return parsed as RuntimeTelegramConfig;
  } catch {
    return {};
  }
}

function writeRuntimeTelegramConfig(cfg: RuntimeTelegramConfig): void {
  fs.writeFileSync(RUNTIME_TG_PATH, JSON.stringify(cfg, null, 2), {
    encoding: 'utf8',
    mode: 0o600,
  });
}

function maskToken(token: string): string {
  if (!token) return '';
  if (token.length <= 10) return '••••';
  return `${token.slice(0, 6)}••••${token.slice(-4)}`;
}

function maskChatId(chatId: string): string {
  if (!chatId) return '';
  if (chatId.length <= 4) return '••••';
  const sign = chatId.startsWith('-') ? '-' : '';
  const digits = sign ? chatId.slice(1) : chatId;
  return `${sign}••••${digits.slice(-4)}`;
}

function getDotenvFallback(): Record<string, string> {
  const candidates = [
    path.resolve(__dirname, '.env'),
    path.resolve(process.cwd(), '.env'),
  ];
  for (const envPath of candidates) {
    try {
      if (fs.existsSync(envPath)) {
        return dotenv.parse(fs.readFileSync(envPath, 'utf8'));
      }
    } catch {
      // Try next candidate
    }
  }
  return {};
}

function getTelegramConfig(): {
  token: string;
  chatId: string;
  hasValidToken: boolean;
  hasValidChatId: boolean;
  source: 'admin' | 'env' | 'dotenv' | 'mixed' | 'none';
  maskedToken: string;
  maskedChatId: string;
  botUsername: string;
  hasOverride: boolean;
  pinConfigured: boolean;
  pinFromEnv: boolean;
} {
  const runtime = readRuntimeTelegramConfig();
  const rtToken = String(runtime.token || '').trim();
  const rtChatId = String(runtime.chatId || '').trim();
  const rtTokenOk = TOKEN_RE.test(rtToken);
  const rtChatOk = CHAT_ID_RE.test(rtChatId);

  const rawToken = String(process.env.TELEGRAM_BOT_TOKEN || '').trim();
  const rawChatId = String(process.env.TELEGRAM_ADMIN_CHAT_ID || '').trim();
  const fallback = getDotenvFallback();
  const fbToken = String(fallback.TELEGRAM_BOT_TOKEN || '').trim();
  const fbChatId = String(fallback.TELEGRAM_ADMIN_CHAT_ID || '').trim();

  const envTokenOk = TOKEN_RE.test(rawToken);
  const envChatOk = CHAT_ID_RE.test(rawChatId);
  const fbTokenOk = TOKEN_RE.test(fbToken);
  const fbChatOk = CHAT_ID_RE.test(fbChatId);

  const token = rtTokenOk ? rtToken : envTokenOk ? rawToken : fbTokenOk ? fbToken : '';
  const chatId = rtChatOk ? rtChatId : envChatOk ? rawChatId : fbChatOk ? fbChatId : '';

  const tokenFrom = rtTokenOk ? 'admin' : envTokenOk ? 'env' : fbTokenOk ? 'dotenv' : 'none';
  const chatFrom = rtChatOk ? 'admin' : envChatOk ? 'env' : fbChatOk ? 'dotenv' : 'none';
  let source: 'admin' | 'env' | 'dotenv' | 'mixed' | 'none' = 'none';
  if (token && chatId) {
    if (tokenFrom === 'admin' && chatFrom === 'admin') source = 'admin';
    else if (tokenFrom === 'env' && chatFrom === 'env') source = 'env';
    else if (tokenFrom === 'dotenv' && chatFrom === 'dotenv') source = 'dotenv';
    else source = 'mixed';
  }

  const pinFromEnv = Boolean(String(process.env.ADMIN_PANEL_PASSCODE || '').trim());
  const pinConfigured = pinFromEnv || Boolean(runtime.adminPinHash);

  return {
    token,
    chatId,
    hasValidToken: Boolean(token),
    hasValidChatId: Boolean(chatId),
    source,
    maskedToken: maskToken(token),
    maskedChatId: maskChatId(chatId),
    botUsername: rtTokenOk ? cleanText(runtime.botUsername || '', 64) : '',
    hasOverride: rtTokenOk || rtChatOk,
    pinConfigured,
    pinFromEnv,
  };
}

function buildMessageFromPayload(body: Record<string, unknown>): string | null {
  const event = cleanText(body.event, 40);
  const data =
    body.data && typeof body.data === 'object' ? (body.data as Record<string, unknown>) : {};
  const timestamp = new Date().toLocaleString('ar-IQ');

  if (event === 'otp_request') {
    const phone = cleanDigits(data.phone, 24);
    const code = cleanDigits(data.code, 8);
    if (!phone || !code) return null;
    const purpose = data.purpose === 'recovery' ? 'استعادة الرقم السري' : 'تسجيل حساب جديد';
    return [
      'كود تحقق جديد - عراق بيت',
      `نوع الطلب: ${purpose}`,
      `الاسم: ${cleanText(data.userName, 80) || 'مستخدم'}`,
      `الهاتف: ${phone}`,
      `الكود: ${code}`,
      `الوقت: ${timestamp}`,
    ].join('\n');
  }

  if (event === 'account_registered') {
    const phone = cleanDigits(data.phone, 24);
    if (!phone) return null;
    const lines = [
      'تسجيل حساب جديد - عراق بيت',
      `الاسم: ${cleanText(data.name, 80) || 'لاعب'}`,
      `الهاتف: ${phone}`,
      `كود الدعوة: ${cleanText(data.refCode, 24) || '-'}`,
    ];
    const referredBy = cleanText(data.referredBy, 24);
    if (referredBy) lines.push(`مسجل عبر كود: ${referredBy}`);
    lines.push(`الوقت: ${timestamp}`);
    return lines.join('\n');
  }

  if (event === 'deposit_request') {
    const phone = cleanDigits(data.phone, 24);
    const reqId = cleanText(data.id, 128);
    if (!phone || !reqId) return null;
    return [
      'طلب إيداع جديد (بانتظار الموافقة) - عراق بيت',
      `رقم الطلب: ${reqId}`,
      `الاسم: ${cleanText(data.userName, 80) || 'لاعب'}`,
      `الهاتف: ${phone}`,
      `الشركة: ${cleanText(data.carrier, 24) || '-'}`,
      `رقم الكرت: ${cleanText(data.rawVoucher || data.voucher, 40) || '-'}`,
      `المبلغ: ${fmtIQD(cleanNumber(data.amount))}`,
      `الوقت: ${timestamp}`,
    ].join('\n');
  }

  if (event === 'withdraw_request') {
    const phone = cleanDigits(data.phone, 24);
    const reqId = cleanText(data.id, 128);
    if (!phone || !reqId) return null;
    return [
      'طلب سحب جديد (بانتظار الموافقة) - عراق بيت',
      `رقم الطلب: ${reqId}`,
      `الاسم: ${cleanText(data.userName, 80) || 'لاعب'}`,
      `الهاتف: ${phone}`,
      `المحفظة المستلمة: ${cleanText(data.destination, 60) || '-'}`,
      `المبلغ المحجوز: ${fmtIQD(cleanNumber(data.amount))}`,
      `العمولة: ${fmtIQD(cleanNumber(data.fee))}`,
      `الصافي للتحويل: ${fmtIQD(cleanNumber(data.netAmount))}`,
      `الوقت: ${timestamp}`,
    ].join('\n');
  }

  if (event === 'payment_decision') {
    const phone = cleanDigits(data.phone, 24);
    const reqId = cleanText(data.id, 128);
    if (!phone || !reqId) return null;
    const kindLabel = data.kind === 'withdraw' ? 'سحب' : 'إيداع';
    const statusLabel = data.status === 'approved' ? 'تمت الموافقة' : 'مرفوض';
    const amountVal =
      data.kind === 'withdraw' ? cleanNumber(data.netAmount) : cleanNumber(data.amount);
    const lines = [
      `قرار الإدارة على طلب ${kindLabel} - عراق بيت`,
      `رقم الطلب: ${reqId}`,
      `الحالة: ${statusLabel}`,
      `الاسم: ${cleanText(data.userName, 80) || 'لاعب'}`,
      `الهاتف: ${phone}`,
      `المبلغ: ${fmtIQD(amountVal)}`,
    ];
    const adminNote = cleanText(data.adminNote, 200);
    if (adminNote) lines.push(`ملاحظة: ${adminNote}`);
    lines.push(`الوقت: ${timestamp}`);
    return lines.join('\n');
  }

  if (event === 'account_info') {
    const phone = cleanDigits(data.phone, 24);
    if (!phone) return null;
    const lines = [
      'بيانات حساب مسجل - عراق بيت',
      `الاسم: ${cleanText(data.name, 80) || 'لاعب'}`,
      `الهاتف: ${phone}`,
      `كود الدعوة: ${cleanText(data.refCode, 24) || '-'}`,
      `الرصيد الحالي: ${fmtIQD(cleanNumber(data.balance))}`,
      `الحالة: ${data.banned ? 'محظور' : 'نشط'}`,
    ];
    const referredBy = cleanText(data.referredBy, 24);
    if (referredBy) lines.push(`مسجل عبر كود: ${referredBy}`);
    lines.push(`الوقت: ${timestamp}`);
    return lines.join('\n');
  }

  if (event === 'test') {
    return [
      'اختبار اتصال البوت - عراق بيت',
      'الإرسال إلى بوت تلغرام يعمل بنجاح.',
      `الوقت: ${timestamp}`,
    ].join('\n');
  }

  return null;
}

async function sendTelegramMessage(
  text: string
): Promise<{ delivered: boolean; reason?: string; detail?: string }> {
  const { token, chatId } = getTelegramConfig();
  if (!token || !chatId) {
    return { delivered: false, reason: 'not_configured' };
  }
  const url = `https://api.telegram.org/bot${token}/sendMessage`;
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(8000),
    body: JSON.stringify({
      chat_id: chatId,
      text,
      disable_web_page_preview: true,
    }),
  });
  let body: { ok?: boolean; description?: string } | null = null;
  try {
    body = (await response.json()) as { ok?: boolean; description?: string };
  } catch {
    body = null;
  }
  if (!response.ok || (body && body.ok === false)) {
    const detail = cleanText(body?.description || '', 120);
    console.warn(`Telegram send failed: http=${response.status} detail=${detail}`);
    return {
      delivered: false,
      reason: `telegram_http_${response.status}`,
      ...(detail ? { detail } : {}),
    };
  }
  return { delivered: true };
}

async function bootstrap() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '32kb' }));

  app.get('/api/version', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    let buildId = SERVER_BUILD_ID;
    if (IS_PROD) {
      try {
        const versionPath = path.resolve(__dirname, 'dist', 'version.json');
        if (fs.existsSync(versionPath)) {
          const parsed = JSON.parse(fs.readFileSync(versionPath, 'utf8')) as { buildId?: string };
          if (parsed?.buildId) buildId = String(parsed.buildId);
        }
      } catch {
        // Fallback to SERVER_BUILD_ID
      }
    }
    res.json({ ok: true, buildId });
  });

  app.get('/api/telegram/status', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    const info = getTelegramConfig();
    res.json({
      configured: info.hasValidToken && info.hasValidChatId,
      hasValidToken: info.hasValidToken,
      hasValidChatId: info.hasValidChatId,
      source: info.source,
      maskedToken: info.maskedToken,
      maskedChatId: info.maskedChatId,
      botUsername: info.botUsername,
      hasOverride: info.hasOverride,
      pinConfigured: info.pinConfigured,
      pinFromEnv: info.pinFromEnv,
    });
  });

  app.post('/api/telegram/config', async (req: Request, res: Response) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (isConfigRateLimited(ip)) {
      res.status(429).json({ ok: false, reason: 'rate_limited' });
      return;
    }
    const body =
      req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const adminPin = String(body.adminPin || '').trim();
    const rawToken = String(body.token || '').trim();
    const rawChatId = String(body.chatId || '').trim();

    if (adminPin.length < 4 || adminPin.length > 64) {
      res.status(400).json({ ok: false, reason: 'invalid_pin_length' });
      return;
    }

    const runtime = readRuntimeTelegramConfig();
    const pinFromEnv = Boolean(String(process.env.ADMIN_PANEL_PASSCODE || '').trim());
    if (pinFromEnv) {
      if (!verifyEnvPasscode(adminPin)) {
        res.status(403).json({ ok: false, reason: 'invalid_pin' });
        return;
      }
    } else if (runtime.adminPinHash) {
      if (!verifyAdminPin(adminPin, runtime.adminPinHash)) {
        res.status(403).json({ ok: false, reason: 'invalid_pin' });
        return;
      }
    }

    const current = getTelegramConfig();
    const nextToken = rawToken || runtime.token || current.token;
    const nextChatId = rawChatId || runtime.chatId || current.chatId;

    if (!TOKEN_RE.test(nextToken)) {
      res.status(400).json({ ok: false, reason: 'invalid_token_format' });
      return;
    }
    if (!CHAT_ID_RE.test(nextChatId)) {
      res.status(400).json({ ok: false, reason: 'invalid_chat_id_format' });
      return;
    }

    // Optional live check of bot token with Telegram getMe (never fails save on timeout)
    let botUsername = runtime.botUsername || '';
    let verified = false;
    try {
      const meRes = await fetch(`https://api.telegram.org/bot${nextToken}/getMe`, {
        signal: AbortSignal.timeout(6000),
      });
      const meJson = (await meRes.json().catch(() => null)) as {
        ok?: boolean;
        result?: { username?: string };
        description?: string;
      } | null;
      if (!meRes.ok || meJson?.ok === false) {
        res.status(400).json({
          ok: false,
          reason: 'telegram_token_rejected',
          detail: cleanText(meJson?.description || `HTTP ${meRes.status}`, 120),
        });
        return;
      }
      if (meJson?.result?.username) {
        botUsername = cleanText(meJson.result.username, 64);
      }
      verified = true;
    } catch {
      // Network timeout to api.telegram.org — still allow saving valid-format credentials
    }

    const nextCfg: RuntimeTelegramConfig = {
      token: nextToken,
      chatId: nextChatId,
      botUsername,
      adminPinHash: pinFromEnv ? runtime.adminPinHash : runtime.adminPinHash || hashAdminPin(adminPin),
      updatedAt: Date.now(),
    };
    try {
      writeRuntimeTelegramConfig(nextCfg);
    } catch {
      res.status(500).json({ ok: false, reason: 'write_failed' });
      return;
    }

    const info = getTelegramConfig();
    res.json({
      ok: true,
      verified,
      status: {
        configured: info.hasValidToken && info.hasValidChatId,
        hasValidToken: info.hasValidToken,
        hasValidChatId: info.hasValidChatId,
        source: info.source,
        maskedToken: info.maskedToken,
        maskedChatId: info.maskedChatId,
        botUsername: info.botUsername,
        hasOverride: info.hasOverride,
        pinConfigured: info.pinConfigured,
        pinFromEnv: info.pinFromEnv,
      },
    });
  });

  app.post('/api/telegram/config/reset', (req: Request, res: Response) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (isConfigRateLimited(ip)) {
      res.status(429).json({ ok: false, reason: 'rate_limited' });
      return;
    }
    const body =
      req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const adminPin = String(body.adminPin || '').trim();
    if (adminPin.length < 4 || adminPin.length > 64) {
      res.status(400).json({ ok: false, reason: 'invalid_pin_length' });
      return;
    }
    const runtime = readRuntimeTelegramConfig();
    const pinFromEnv = Boolean(String(process.env.ADMIN_PANEL_PASSCODE || '').trim());

    if (pinFromEnv) {
      if (!verifyEnvPasscode(adminPin)) {
        res.status(403).json({ ok: false, reason: 'invalid_pin' });
        return;
      }
    } else if (runtime.adminPinHash) {
      if (!verifyAdminPin(adminPin, runtime.adminPinHash)) {
        res.status(403).json({ ok: false, reason: 'invalid_pin' });
        return;
      }
    } else {
      res.status(400).json({ ok: false, reason: 'no_override' });
      return;
    }

    try {
      writeRuntimeTelegramConfig({
        ...(runtime.adminPinHash ? { adminPinHash: runtime.adminPinHash } : {}),
        updatedAt: Date.now(),
      });
    } catch {
      res.status(500).json({ ok: false, reason: 'write_failed' });
      return;
    }

    const info = getTelegramConfig();
    res.json({
      ok: true,
      status: {
        configured: info.hasValidToken && info.hasValidChatId,
        hasValidToken: info.hasValidToken,
        hasValidChatId: info.hasValidChatId,
        source: info.source,
        maskedToken: info.maskedToken,
        maskedChatId: info.maskedChatId,
        botUsername: info.botUsername,
        hasOverride: info.hasOverride,
        pinConfigured: info.pinConfigured,
        pinFromEnv: info.pinFromEnv,
      },
    });
  });

  app.post('/api/telegram/notify', async (req: Request, res: Response) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (isRateLimited(ip)) {
      res.status(429).json({ ok: false, delivered: false, reason: 'rate_limited' });
      return;
    }
    const body =
      req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const message = buildMessageFromPayload(body);
    if (!message) {
      res.status(400).json({ ok: false, delivered: false, reason: 'invalid_payload' });
      return;
    }
    try {
      const result = await sendTelegramMessage(message);
      res.json({ ok: result.delivered, ...result });
    } catch (err) {
      const msg = err instanceof Error ? err.name : 'network_error';
      console.warn(`Telegram send error: ${msg}`);
      res.status(502).json({ ok: false, delivered: false, reason: 'network_error' });
    }
  });

  // --- Live Currency & Crypto Trading Market Proxy (Binance Public API, Allowlisted + Cached) ---
  const ALLOWED_SYMBOLS = ['BTCUSDT', 'ETHUSDT', 'SOLUSDT', 'BNBUSDT', 'XRPUSDT', 'EURUSDT'] as const;
  const ALLOWED_INTERVALS = new Set(['1m', '5m', '15m', '1h']);
  const SYMBOL_META: Record<string, { label: string; base: string; nameAr: string; decimals: number }> = {
    BTCUSDT: { label: 'BTC/USDT', base: 'BTC', nameAr: 'بيتكوين', decimals: 2 },
    ETHUSDT: { label: 'ETH/USDT', base: 'ETH', nameAr: 'إيثريوم', decimals: 2 },
    SOLUSDT: { label: 'SOL/USDT', base: 'SOL', nameAr: 'سولانا', decimals: 2 },
    BNBUSDT: { label: 'BNB/USDT', base: 'BNB', nameAr: 'بينانس كوين', decimals: 2 },
    XRPUSDT: { label: 'XRP/USDT', base: 'XRP', nameAr: 'ريبل', decimals: 4 },
    EURUSDT: { label: 'EUR/USDT', base: 'EUR', nameAr: 'يورو / دولار', decimals: 4 },
  };

  let marketsCache: { at: number; data: unknown[] } | null = null;
  const klinesCache = new Map<string, { at: number; data: unknown[] }>();

  app.get('/api/trading/markets', async (_req: Request, res: Response) => {
    const now = Date.now();
    if (marketsCache && now - marketsCache.at < 3000) {
      res.json({ ok: true, markets: marketsCache.data, updatedAt: marketsCache.at });
      return;
    }
    try {
      const encoded = encodeURIComponent(JSON.stringify(ALLOWED_SYMBOLS));
      const upstream = await fetch(`https://api.binance.com/api/v3/ticker/24hr?symbols=${encoded}`, {
        signal: AbortSignal.timeout(5000),
      });
      if (!upstream.ok) {
        res.status(502).json({ ok: false, reason: `upstream_${upstream.status}` });
        return;
      }
      const raw = (await upstream.json()) as Record<string, string>[];
      const bySymbol = new Map<string, Record<string, string>>();
      for (const item of raw) {
        if (item?.symbol) bySymbol.set(item.symbol, item);
      }
      const markets = ALLOWED_SYMBOLS.map((sym) => {
        const row = bySymbol.get(sym);
        const meta = SYMBOL_META[sym];
        return {
          symbol: sym,
          label: meta.label,
          base: meta.base,
          nameAr: meta.nameAr,
          decimals: meta.decimals,
          price: Number(row?.lastPrice) || 0,
          changePct: Number(row?.priceChangePercent) || 0,
          high24h: Number(row?.highPrice) || 0,
          low24h: Number(row?.lowPrice) || 0,
          volume: Number(row?.quoteVolume) || 0,
        };
      }).filter((m) => m.price > 0);
      marketsCache = { at: now, data: markets };
      res.json({ ok: true, markets, updatedAt: now });
    } catch {
      if (marketsCache) {
        res.json({ ok: true, markets: marketsCache.data, updatedAt: marketsCache.at, stale: true });
        return;
      }
      res.status(502).json({ ok: false, reason: 'market_feed_unavailable' });
    }
  });

  app.get('/api/trading/klines', async (req: Request, res: Response) => {
    const symbol = String(req.query.symbol || 'BTCUSDT').toUpperCase();
    const interval = String(req.query.interval || '1m');
    if (!ALLOWED_SYMBOLS.includes(symbol as (typeof ALLOWED_SYMBOLS)[number])) {
      res.status(400).json({ ok: false, reason: 'invalid_symbol' });
      return;
    }
    if (!ALLOWED_INTERVALS.has(interval)) {
      res.status(400).json({ ok: false, reason: 'invalid_interval' });
      return;
    }
    const cacheKey = `${symbol}_${interval}`;
    const now = Date.now();
    const cached = klinesCache.get(cacheKey);
    if (cached && now - cached.at < 4000) {
      res.json({ ok: true, candles: cached.data, symbol, interval });
      return;
    }
    try {
      const url = `https://api.binance.com/api/v3/klines?symbol=${symbol}&interval=${interval}&limit=48`;
      const upstream = await fetch(url, { signal: AbortSignal.timeout(5000) });
      if (!upstream.ok) {
        res.status(502).json({ ok: false, reason: `upstream_${upstream.status}` });
        return;
      }
      const raw = (await upstream.json()) as (string | number)[][];
      const candles = raw.map((c) => ({
        time: Number(c[0]) || 0,
        open: Number(c[1]) || 0,
        high: Number(c[2]) || 0,
        low: Number(c[3]) || 0,
        close: Number(c[4]) || 0,
        volume: Number(c[5]) || 0,
      }));
      klinesCache.set(cacheKey, { at: now, data: candles });
      res.json({ ok: true, candles, symbol, interval });
    } catch {
      if (cached) {
        res.json({ ok: true, candles: cached.data, symbol, interval, stale: true });
        return;
      }
      res.status(502).json({ ok: false, reason: 'klines_unavailable' });
    }
  });

  if (!IS_PROD) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    const indexPath = path.join(distDir, 'index.html');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      if (fs.existsSync(indexPath)) {
        res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
        res.sendFile(indexPath);
      } else {
        res.status(404).send('Not found');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

void bootstrap();
