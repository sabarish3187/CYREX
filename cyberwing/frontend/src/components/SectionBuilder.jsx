import { useState, useRef } from 'react'

export default function SectionBuilder({ onSend, sessionId, disabled, onCancel }) {
    const [rows, setRows] = useState([{ title: '', length: 'medium' }])
    const inputRefs = useRef([])

    const addRow = () => {
        setRows(p => [...p, { title: '', length: 'medium' }])
        setTimeout(() => {
            const idx = rows.length
            if (inputRefs.current[idx]) inputRefs.current[idx].focus()
        }, 0)
    }

    const removeRow = (i) => {
        setRows(p => p.length === 1 ? [{ title: '', length: 'medium' }] : p.filter((_, j) => j !== i))
    }

    const updateRow = (i, key, val) => {
        setRows(p => p.map((r, j) => j === i ? { ...r, [key]: val } : r))
    }

    const handleRun = () => {
        const lengthMap = { short: 30, medium: 100, long: 200 }
        const filled = rows.map(r => ({ title: String(r.title || '').trim(), words: lengthMap[r.length] || 100 })).filter(r => r.title.length > 0)
        if (!filled.length) return
        const payload = filled.map(r => `${r.title} (${r.words} words)`).join('\n')
        onSend(payload, sessionId, 'sectionwise')
        setRows([{ title: '', length: 'medium' }])
    }

    const hasContent = rows.some(r => String(r.title || '').trim().length > 0)

    return (
        <div className="section-builder-integrated">
            {/* The outer container styling makes this look like part of the inbox */}

            <div className="section-slot-list scrollable">
                {rows.map((row, i) => (
                    <div key={i} className="section-slot-row">
                        <span className="section-slot-index">{i + 1}.</span>
                        <input
                            ref={el => { inputRefs.current[i] = el }}
                            className="section-title-input"
                            placeholder="e.g. Memory Forensics, Data Leakage Summary…"
                            value={row.title}
                            onChange={e => updateRow(i, 'title', e.target.value)}
                            onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); addRow() } }}
                            disabled={disabled}
                        />
                        <div className="section-length-toggle pill">
                            {['short', 'medium', 'long'].map(len => (
                                <button
                                    key={len}
                                    type="button"
                                    className={`length-btn ${row.length === len ? 'active' : ''}`}
                                    onClick={() => updateRow(i, 'length', len)}
                                    disabled={disabled}
                                    title={len === 'short' ? '~30 words' : len === 'medium' ? '~100 words' : '~200 words'}
                                >
                                    {len[0].toUpperCase()}
                                </button>
                            ))}
                        </div>
                        <button
                            type="button"
                            className="section-remove-btn"
                            onClick={() => removeRow(i)}
                            disabled={disabled || rows.length === 1}
                        >
                            ×
                        </button>
                    </div>
                ))}
            </div>

            <div className="sb-footer">
                <button type="button" className="toolbar-btn" style={{ background: 'rgba(131, 188, 255, 0.08)', color: 'var(--blue-1)' }} onClick={addRow} disabled={disabled} title="Add Chapter">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                        <line x1="12" y1="5" x2="12" y2="19"></line>
                        <line x1="5" y1="12" x2="19" y2="12"></line>
                    </svg>
                </button>
                <button
                    type="button"
                    className="toolbar-btn send-btn-pill"
                    onClick={handleRun}
                    disabled={disabled || !hasContent}
                >
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                        <line x1="12" y1="19" x2="12" y2="5"></line>
                        <polyline points="5 12 12 5 19 12"></polyline>
                    </svg>
                </button>
            </div>
        </div>
    )
}
