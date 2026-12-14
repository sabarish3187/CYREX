import { toonDecode } from '../utils/toon.js'

const BASE = '/api'  // Proxied by Vite to localhost:8000

export const api = {
    status: () => fetch(`${BASE}/status`, { cache: 'no-store' }).then(r => r.json()),

    session: (id) => fetch(`${BASE}/session/${id}`, { cache: 'no-store' }).then(r => r.json()),
    sessions: () => fetch(`${BASE}/sessions`, { cache: 'no-store' }).then(r => r.json()),

    upload: async (file, sessionId) => {
        const form = new FormData()
        form.append('file', file)
        if (sessionId) form.append('session_id', sessionId)
        const r = await fetch(`${BASE}/upload`, { method: 'POST', body: form })
        if (!r.ok) throw new Error(await r.text())
        return r.json()
    },

    chat: async (
        message,
        sessionId,
        privacyShield = false,
        mode = "agent",
        liveStream = false,
        analysisStyle = "quick",
        source = "ui",
        modelName = "qwen2.5",
    ) => {
        const r = await fetch(`${BASE}/chat`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                message,
                session_id: sessionId,
                privacy_shield: privacyShield,
                mode,
                live_stream: liveStream,
                analysis_style: analysisStyle,
                source,
                model_name: modelName,
            })
        })
        if (r.status === 429) {
            const retry = r.headers.get('Retry-After') || '60'
            throw new Error(`Rate limit reached — please wait ${retry}s before sending another request.`)
        }
        if (!r.ok) throw new Error(await r.text())
        return r.json()
    },

    submitReview: async (sessionId, choice, reviewer = 'officer', note = '') => {
        const r = await fetch(`${BASE}/session/${sessionId}/review`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ choice, reviewer, note }),
        })
        if (!r.ok) throw new Error(await r.text())
        return r.json()
    },

    deleteSession: async (id) => {
        const r = await fetch(`${BASE}/session/${id}`, { method: 'DELETE' })
        if (!r.ok) throw new Error(await r.text())
        return r.json()
    },

    // Download URL (Content-Disposition: attachment).
    reportUrl: (filename) => `${BASE}/report/${encodeURIComponent(filename)}`,
    // Inline URL for in-app preview (Content-Disposition: inline → renders in an iframe).
    reportPreviewUrl: (filename) => `${BASE}/report/${encodeURIComponent(filename)}?inline=1`,
}

export function connectSSE(sessionId, onStep, onDone, onError) {
    const es = new EventSource(`${BASE}/stream/${sessionId}`)

    es.onmessage = (e) => {
        try {
            // Use toonDecode — handles both TOON "T:type|S:step|C:content" and JSON fallback
            const data = toonDecode(e.data)
            if (!data || typeof data !== 'object') return
            if (data.type === 'ping') return
            if (data.type === 'done' || data.type === 'error') {
                es.close()
                if (data.type === 'error') onError?.(data.content || 'Agent error')
                else onDone?.()
                return
            }
            onStep(data)
        } catch (err) {
            // Silently swallow — avoids console spam for transient parse issues
            console.warn('[SSE] Unhandled message:', e.data?.slice(0, 60))
        }
    }

    es.onerror = () => {
        es.close()
        onError?.('Connection lost')
    }

    return () => es.close()
}
