import { useState } from 'react'

const FIELDS = [
    { key: 'case_number',      label: 'Case Number',         placeholder: 'CR No. 001/2026' },
    { key: 'complainant_name', label: 'Complainant Name',    placeholder: 'Full name of victim' },
    { key: 'station_name',     label: 'Police Station',      placeholder: 'Tamil Nadu Cyber Crime Cell, Chennai' },
    { key: 'officer_name',     label: 'Investigating Officer', placeholder: 'Inspector / SI name' },
]

export default function FIRModal({ sessionId, onClose }) {
    const [form, setForm] = useState({
        case_number: '',
        complainant_name: '',
        station_name: 'Tamil Nadu Cyber Crime Cell, Chennai',
        officer_name: '',
    })
    const [fir,    setFir]    = useState(null)
    const [loading, setLoading] = useState(false)
    const [error,  setError]  = useState('')
    const [copied, setCopied] = useState(false)

    async function generate() {
        setLoading(true)
        setError('')
        setFir(null)
        try {
            const r = await fetch(`/api/session/${sessionId}/fir-draft`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(form),
            })
            const data = await r.json()
            if (!r.ok) throw new Error(data.detail || `HTTP ${r.status}`)
            setFir(data)
        } catch (e) {
            setError(e.message)
        } finally {
            setLoading(false)
        }
    }

    function copyText() {
        if (!fir?.fir_text) return
        navigator.clipboard.writeText(fir.fir_text).then(() => {
            setCopied(true)
            setTimeout(() => setCopied(false), 2000)
        })
    }

    function downloadTxt() {
        if (!fir?.fir_text) return
        const blob = new Blob([fir.fir_text], { type: 'text/plain' })
        const a = document.createElement('a')
        a.href = URL.createObjectURL(blob)
        a.download = `FIR_${(fir.case_number || 'draft').replace(/\s/g, '_')}_${new Date().toISOString().slice(0, 10)}.txt`
        a.click()
        URL.revokeObjectURL(a.href)
    }

    return (
        <div className="fir-overlay" onClick={e => e.target === e.currentTarget && onClose()}>
            <div className="fir-modal">

                {/* ── Header ── */}
                <div className="fir-modal-hd">
                    <div>
                        <div className="ldv2-header-label" style={{ marginBottom: 4 }}>FIR AUTO-DRAFT</div>
                        <div style={{ fontSize: 11, color: 'var(--text-3)', lineHeight: 1.4 }}>
                            AI-generated from investigation findings · Tamil Nadu Cyber Wing
                        </div>
                    </div>
                    <button className="fir-close-btn" onClick={onClose} aria-label="Close">✕</button>
                </div>

                {!fir ? (
                    /* ── Form ── */
                    <div className="fir-body">
                        <div className="fir-grid">
                            {FIELDS.map(({ key, label, placeholder }) => (
                                <div key={key} className="fir-field">
                                    <label className="fir-field-label">{label}</label>
                                    <input
                                        className="fir-input"
                                        value={form[key]}
                                        placeholder={placeholder}
                                        onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))}
                                    />
                                </div>
                            ))}
                        </div>

                        <div className="fir-info-box">
                            <span style={{ opacity: 0.6 }}>ℹ</span>
                            {' '}The FIR narrative is generated from the last investigation run in this session.
                            Run an investigation first if you haven&apos;t already.
                        </div>

                        {error && <div className="fir-error-box">{error}</div>}

                        <button
                            className="fir-generate-btn"
                            onClick={generate}
                            disabled={loading}
                        >
                            {loading
                                ? <><span className="fir-spinner" /> Generating via AI…</>
                                : '⚖ Generate FIR Draft'}
                        </button>
                    </div>
                ) : (
                    /* ── Result ── */
                    <div className="fir-result">
                        <div className="fir-result-bar">
                            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                                <span className="fir-ready-badge">✓ Draft Ready</span>
                                <span style={{ fontSize: 10, color: 'var(--text-3)' }}>
                                    {new Date(fir.generated_at).toLocaleString('en-IN')}
                                </span>
                            </div>
                            <div style={{ display: 'flex', gap: 6 }}>
                                <button className="fir-mini-btn" onClick={copyText}>
                                    {copied ? '✓ Copied' : 'Copy'}
                                </button>
                                <button className="fir-mini-btn" onClick={downloadTxt}>
                                    ↓ .txt
                                </button>
                                <button className="fir-mini-btn" onClick={() => { setFir(null); setError('') }}>
                                    ↺ Redo
                                </button>
                            </div>
                        </div>
                        <div className="fir-text-area">
                            <pre className="fir-pre">{fir.fir_text}</pre>
                        </div>
                    </div>
                )}
            </div>
        </div>
    )
}
