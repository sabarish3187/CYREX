const { Client, LocalAuth } = require('whatsapp-web.js');
const qrcode = require('qrcode-terminal');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const FormData = require('form-data');
const mime = require('mime-types');

// --- Configuration ---
const CYBERWING_API_URL = process.env.CYBERWING_API_URL || 'http://localhost:8000';
const TEMP_DIR = path.join(__dirname, 'temp_evidence');

if (!fs.existsSync(TEMP_DIR)) {
    fs.mkdirSync(TEMP_DIR, { recursive: true });
}

console.log('Starting CyberWing WhatsApp Bridge');

process.on('unhandledRejection', (reason) => {
    console.warn('[Bridge] Unhandled rejection:', reason?.message || reason);
});
process.on('uncaughtException', (err) => {
    console.warn('[Bridge] Uncaught exception:', err?.message || err);
});

// ── Connection state ─────────────────────────────────────────
let isConnected = false;
let reconnectAttempts = 0;
const RECONNECT_BASE_MS = 5000;   // 5s
const RECONNECT_MAX_MS  = 300000; // 5 min cap

function reconnectDelay() {
    // Exponential backoff: 5s, 10s, 20s, 40s … capped at 5min
    const delay = Math.min(RECONNECT_BASE_MS * Math.pow(2, reconnectAttempts), RECONNECT_MAX_MS);
    reconnectAttempts++;
    return delay;
}

function scheduleReconnect() {
    const delay = reconnectDelay();
    console.log(`[Bridge] Reconnecting in ${Math.round(delay / 1000)}s (attempt ${reconnectAttempts})…`);
    setTimeout(() => {
        console.log('[Bridge] Attempting reconnect…');
        try {
            client.initialize().catch((err) => {
                console.warn('[Bridge] Reconnect initialize() failed:', err?.message || err);
                scheduleReconnect();
            });
        } catch (err) {
            console.warn('[Bridge] Reconnect error:', err?.message || err);
            scheduleReconnect();
        }
    }, delay);
}

// ── Session & state per contact ──────────────────────────────
const contactState = new Map();

function getState(contactId) {
    if (!contactState.has(contactId)) {
        contactState.set(contactId, {
            sessionId: null,
            mode: 'ask',
            messageCount: 0,
            startedAt: new Date(),
        });
    }
    return contactState.get(contactId);
}

function resetState(contactId) {
    contactState.set(contactId, {
        sessionId: null,
        mode: getState(contactId).mode,
        messageCount: 0,
        startedAt: new Date(),
    });
}

// ── Loop prevention ──────────────────────────────────────────
const bridgeReplies = new Set();
const processing    = new Set();

async function safeReply(msg, text) {
    const body = text.length > 4000 ? text.substring(0, 3997) + '...' : text;
    try {
        const sent = await msg.reply(body);
        if (sent?.id?._serialized) {
            bridgeReplies.add(sent.id._serialized);
            setTimeout(() => bridgeReplies.delete(sent.id._serialized), 30000);
        }
    } catch (e) {
        console.warn('[Bridge] safeReply failed:', e.message);
    }
}

// ── Commands ─────────────────────────────────────────────────
const HELP_TEXT = `*CyberWing Bridge — Commands*

/help — Show this message
/new — Start a fresh conversation (clear session)
/clear — Alias for /new
/status — Check CyberWing & AI model status
/mode ask — Switch to RAG chat mode (default)
/mode investigate — Switch to file investigation mode
/session — Show current session info
/ping — Quick connectivity check
/about — About CyberWing

*How to use:*
• Just type any question for an instant AI answer
• Send a file (.log, .pcap, .pdf, .csv) to analyse it
• Type your question along with a file for guided analysis`;

const COMMANDS = {
    '/help':        cmdHelp,
    '/new':         cmdNew,
    '/clear':       cmdNew,
    '/status':      cmdStatus,
    '/mode':        cmdMode,
    '/session':     cmdSession,
    '/ping':        cmdPing,
    '/about':       cmdAbout,
};

async function cmdHelp(msg) {
    await safeReply(msg, HELP_TEXT);
}

async function cmdNew(msg, _args, contactId) {
    resetState(contactId);
    await safeReply(msg, '✅ New session started. Previous conversation cleared.\nAsk a new question or send an evidence file.');
}

async function cmdStatus(msg) {
    try {
        const res = await axios.get(`${CYBERWING_API_URL}/api/status`, { timeout: 8000 });
        const d = res.data;
        const text = [
            `*CyberWing Status*`,
            `API: ${d.status === 'online' ? '🟢 Online' : '🔴 Offline'}`,
            `AI Model: ${d.ollama === 'connected' ? '🟢 Connected' : '🔴 Disconnected'} (${d.model || 'qwen2.5'})`,
            `Tools loaded: ${d.tool_count || 0}`,
            `Active sessions: ${d.sessions || 0}`,
            `WhatsApp bridge: ${isConnected ? '🟢 Connected' : '🔴 Offline'}`,
        ].join('\n');
        await safeReply(msg, text);
    } catch (e) {
        await safeReply(msg, `🔴 CyberWing API unreachable.\nMake sure the backend is running at ${CYBERWING_API_URL}`);
    }
}

async function cmdMode(msg, args, contactId) {
    const state = getState(contactId);
    const wanted = (args[0] || '').toLowerCase();
    if (wanted === 'ask' || wanted === 'investigate') {
        state.mode = wanted;
        const desc = wanted === 'ask'
            ? 'RAG chat — answers from knowledge base'
            : 'Investigate — full forensic pipeline on uploaded files';
        await safeReply(msg, `✅ Mode set to *${wanted}*\n${desc}`);
    } else {
        await safeReply(msg, `Current mode: *${state.mode}*\n\nUsage:\n/mode ask\n/mode investigate`);
    }
}

async function cmdSession(msg, _args, contactId) {
    const state = getState(contactId);
    const duration = Math.floor((Date.now() - state.startedAt.getTime()) / 60000);
    await safeReply(msg, [
        `*Session Info*`,
        `Session ID: ${state.sessionId || 'none (fresh on next message)'}`,
        `Mode: ${state.mode}`,
        `Messages: ${state.messageCount}`,
        `Started: ${duration}m ago`,
        ``,
        `Use /new to reset.`,
    ].join('\n'));
}

async function cmdPing(msg) {
    const start = Date.now();
    try {
        await axios.get(`${CYBERWING_API_URL}/api/health`, { timeout: 5000 });
        await safeReply(msg, `🏓 Pong! Bridge: ${isConnected ? 'connected' : 'offline'} | API latency: ${Date.now() - start}ms`);
    } catch (e) {
        await safeReply(msg, `🏓 Bridge: ${isConnected ? 'connected' : 'offline'} | API unreachable (${Date.now() - start}ms)`);
    }
}

async function cmdAbout(msg) {
    await safeReply(msg, [
        '*CyberWing — AI Forensic Investigation*',
        'Local offline cybersecurity AI assistant',
        'Built for Tamil Nadu Cyber Wing',
        '',
        'Powered by: qwen2.5 (Ollama) + Qdrant RAG',
        'Backend: FastAPI + LangGraph',
        'UI: http://localhost:5173',
        '',
        'Type /help to see all commands.',
    ].join('\n'));
}

// ── WhatsApp client factory ───────────────────────────────────
// Defined once, reused across reconnects
let client = createClient();

function createClient() {
    return new Client({
        authStrategy: new LocalAuth({ dataPath: path.join(__dirname, '.wwebjs_auth') }),
        puppeteer: {
            args: ['--no-sandbox', '--disable-setuid-sandbox'],
            timeout: 60000,
        }
    });
}

function attachEvents(c) {
    c.on('qr', (qr) => {
        console.log('\nScan this QR code with your WhatsApp:');
        qrcode.generate(qr, { small: true });
    });

    c.on('ready', () => {
        isConnected = true;
        reconnectAttempts = 0;   // reset backoff on successful connect
        console.log('\n[Bridge] WhatsApp Connected!');
        console.log(`[Bridge] API: ${CYBERWING_API_URL}`);
    });

    c.on('auth_failure', (msg) => {
        isConnected = false;
        console.warn('[Bridge] Auth failure:', msg);
        // Auth failure usually means session is invalid — don't reconnect automatically
        // User needs to re-scan QR
    });

    c.on('disconnected', (reason) => {
        isConnected = false;
        console.warn('[Bridge] Disconnected:', reason);
        // Auto-reconnect for all disconnect reasons
        scheduleReconnect();
    });

    c.on('message_create', async (msg) => {
        // Guard: not connected yet (client.info not available)
        if (!isConnected || !c.info?.wid?._serialized) return;

        // Loop guard 1: our own replies
        if (bridgeReplies.has(msg.id._serialized)) {
            bridgeReplies.delete(msg.id._serialized);
            return;
        }

        if (msg.isStatus || msg.from === 'status@broadcast') return;

        // Only handle messages sent by you to yourself
        if (!msg.fromMe) return;
        if (msg.to !== c.info.wid._serialized) return;

        const msgId = msg.id._serialized;

        // Loop guard 2: already processing
        if (processing.has(msgId)) return;
        processing.add(msgId);

        const contactId = msg.from;

        try {
            if (msg.hasMedia) {
                await handleMedia(msg, contactId);
            } else {
                await handleText(msg, contactId);
            }
        } finally {
            processing.delete(msgId);
        }
    });
}

// ── Media handler ─────────────────────────────────────────────
async function handleMedia(msg, contactId) {
    console.log('\n[Media] Received file');
    await safeReply(msg, '📥 File received. Forwarding to CyberWing for analysis...');

    try {
        const media = await msg.downloadMedia();
        if (!media) {
            await safeReply(msg, '❌ Failed to download the file.');
            return;
        }

        let extension = mime.extension(media.mimetype) || 'bin';
        if (media.filename) {
            const extMatch = media.filename.match(/\.([^.]+)$/);
            if (extMatch) extension = extMatch[1];
        }

        const safeFilename = media.filename || `evidence_${Date.now()}.${extension}`;
        const tempPath = path.join(TEMP_DIR, safeFilename);
        fs.writeFileSync(tempPath, Buffer.from(media.data, 'base64'));

        const uploadForm = new FormData();
        uploadForm.append('file', fs.createReadStream(tempPath), safeFilename);

        const uploadResponse = await axios.post(`${CYBERWING_API_URL}/api/upload`, uploadForm, {
            headers: { ...uploadForm.getHeaders() }
        });

        const sessionId = uploadResponse.data.session_id;
        console.log(`[Media] Uploaded. Session: ${sessionId}`);

        const state = getState(contactId);
        state.sessionId = sessionId;
        state.messageCount += 1;

        const promptText = (msg.body && msg.body.trim())
            ? msg.body
            : 'Analyze this evidence file for suspicious activity and indicators of compromise.';

        await axios.post(`${CYBERWING_API_URL}/api/chat`, {
            message: promptText,
            session_id: sessionId,
            mode: 'investigate',
            source: 'whatsapp',
            privacy_shield: false,
        });

        try { fs.unlinkSync(tempPath); } catch (_) {}

        await safeReply(msg, `✅ *${safeFilename}* sent to CyberWing.\nAnalysis started — view live: http://localhost:5173`);

    } catch (error) {
        console.error('[Media] Error:', error.message);
        await safeReply(msg, `❌ Error: ${error.message}`);
    }
}

// ── Text handler ──────────────────────────────────────────────
async function handleText(msg, contactId) {
    const text = (msg.body || '').trim();
    if (!text) return;

    // Command routing
    if (text.startsWith('/')) {
        const parts   = text.split(/\s+/);
        const cmd     = parts[0].toLowerCase();
        const args    = parts.slice(1);
        const handler = COMMANDS[cmd];
        if (handler) {
            console.log(`[Cmd] ${cmd} ${args.join(' ')}`);
            await handler(msg, args, contactId);
        } else {
            await safeReply(msg, `Unknown command: *${cmd}*\nType /help to see available commands.`);
        }
        return;
    }

    // Normal chat → RAG
    console.log(`\n[Chat] "${text.substring(0, 80)}"`);

    const state = getState(contactId);
    state.messageCount += 1;

    try {
        const response = await axios.post(`${CYBERWING_API_URL}/api/whatsapp/chat`, {
            message: text,
            session_id: state.sessionId || null,
        }, { timeout: 120000 });

        if (response.data.session_id) {
            state.sessionId = response.data.session_id;
        }

        const answer = (response.data.response || '').trim() || 'No answer received.';
        console.log(`[Chat] ${answer.length} chars`);
        await safeReply(msg, answer);

    } catch (error) {
        console.error('[Chat] Error:', error.message);
        await safeReply(msg, `❌ Could not get an answer: ${error.message}`);
    }
}

// ── Startup cleanup & launch ──────────────────────────────────
function cleanupTempFiles() {
    if (fs.existsSync(TEMP_DIR)) {
        for (const file of fs.readdirSync(TEMP_DIR)) {
            try { fs.unlinkSync(path.join(TEMP_DIR, file)); } catch (_) {}
        }
    }
}

cleanupTempFiles();
attachEvents(client);

try {
    client.initialize().catch((err) => {
        console.warn('[Bridge] initialize() failed (no internet?):', err?.message || err);
        console.warn('[Bridge] Backend continues normally. Will retry when online.');
        scheduleReconnect();
    });
} catch (err) {
    console.warn('[Bridge] Could not start:', err?.message || err);
    scheduleReconnect();
}
