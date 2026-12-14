import { useRef, useState, useEffect } from 'react'
import SectionBuilder from './SectionBuilder'

export default function ChatInput({
    onSend,
    onFileUpload,
    disabled,
    chatMode,
    onChatModeChange,
    sessionId,
}) {
    const [text, setText] = useState('')
    const [dragging, setDragging] = useState(false)
    const [pendingFiles, setPendingFiles] = useState([])
    const [isModeDropdownOpen, setIsModeDropdownOpen] = useState(false)
    const [showSectionBuilder, setShowSectionBuilder] = useState(false)
    const fileRef = useRef()
    const textRef = useRef()
    const modeDropdownRef = useRef()

    useEffect(() => {
        const handleClickOutside = (e) => {
            if (modeDropdownRef.current && !modeDropdownRef.current.contains(e.target)) {
                setIsModeDropdownOpen(false)
            }
        }
        document.addEventListener('mousedown', handleClickOutside)
        return () => document.removeEventListener('mousedown', handleClickOutside)
    }, [])

    const handleSend = async () => {
        if (!text.trim() && pendingFiles.length === 0) return

        let currentSid = sessionId || null
        for (const file of pendingFiles) {
            const result = await onFileUpload(file, currentSid)
            if (result && result.session_id) currentSid = result.session_id
        }
        setPendingFiles([])

        if (text.trim()) {
            const finalMode = chatMode === 'sectionwise' ? 'sectionwise' : chatMode === 'ask' ? 'ask' : 'agent'
            onSend(text.trim(), currentSid, 'qwen2.5', finalMode)
            setText('')
            if (textRef.current) textRef.current.style.height = 'auto'
        }
    }

    const handleKeyDown = (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault()
            handleSend()
        }
    }

    const handleDrop = (e) => {
        e.preventDefault()
        setDragging(false)
        const files = Array.from(e.dataTransfer.files)
        setPendingFiles(prev => [...prev, ...files])
    }

    const handleFileChange = (e) => {
        const files = Array.from(e.target.files || [])
        setPendingFiles(prev => [...prev, ...files])
        e.target.value = ''
    }

    const handleTextChange = (e) => {
        setText(e.target.value)
        e.target.style.height = 'auto'
        e.target.style.height = Math.min(e.target.scrollHeight, 160) + 'px'
    }

    const removeFile = (index) => {
        setPendingFiles(prev => prev.filter((_, i) => i !== index))
    }

    // Only chat-relevant modes exposed in the input bar
    // sectionwise/deep agent is available in the LiveDashboard sidebar
    const MODES = [
        { id: 'ask', label: 'Chat', desc: 'Quick conversational answer.' },
        { id: 'agent', label: 'Investigate', desc: 'AI agent with tools — analyzes evidence.' },
        { id: 'sectionwise', label: 'Deep Report', desc: 'Generate multi-chapter forensic reports.' },
    ]

    const activeMode = MODES.find(m => m.id === (chatMode || 'agent')) || MODES[1]

    const placeholderText = dragging
        ? 'Drop files here…'
        : activeMode.id === 'ask'
            ? 'Ask me anything…'
            : activeMode.id === 'sectionwise'
                ? 'Describe requirements for your deep report…'
                : 'Describe what to investigate…'

    return (
        <div className="chat-input-bar">
            <div className="input-wrapper">
                <div
                    className={`unified-input-box ${dragging ? 'drag-over' : ''}`}
                    onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
                    onDragLeave={() => setDragging(false)}
                    onDrop={handleDrop}
                >
                    {activeMode.id === 'sectionwise' && (
                        <SectionBuilder
                            onSend={async (p, s, mode) => {
                                // Upload pending files first if any
                                let currentSid = s || null
                                for (const file of pendingFiles) {
                                    const result = await onFileUpload(file, currentSid)
                                    if (result && result.session_id) currentSid = result.session_id
                                }
                                setPendingFiles([])
                                onSend(p, currentSid, 'qwen2.5', mode)
                            }}
                            sessionId={sessionId}
                            disabled={disabled}
                            onCancel={() => onChatModeChange('agent')}
                        />
                    )}

                    {pendingFiles.length > 0 && (
                        <div className="input-files-row">
                            {pendingFiles.map((f, i) => (
                                <div key={i} className="input-file-chip">
                                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                        <path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"></path>
                                        <polyline points="13 2 13 9 20 9"></polyline>
                                    </svg>
                                    {f.name}
                                    <button type="button" onClick={() => removeFile(i)}>
                                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                            <line x1="18" y1="6" x2="6" y2="18"></line>
                                            <line x1="6" y1="6" x2="18" y2="18"></line>
                                        </svg>
                                    </button>
                                </div>
                            ))}
                        </div>
                    )}

                    {activeMode.id !== 'sectionwise' && (
                        <div className="main-input-area">
                            <textarea
                                ref={textRef}
                                className="chat-textarea"
                                placeholder={placeholderText}
                                value={text}
                                onChange={handleTextChange}
                                onKeyDown={handleKeyDown}
                                rows={1}
                                disabled={disabled}
                            />
                        </div>
                    )}

                    <div className="input-toolbar">
                        <div className="toolbar-left">
                            <button type="button" className="toolbar-btn" onClick={() => fileRef.current?.click()} title="Attach a file">
                                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                    <line x1="12" y1="5" x2="12" y2="19"></line>
                                    <line x1="5" y1="12" x2="19" y2="12"></line>
                                </svg>
                            </button>

                            <div className="toolbar-dropdown-group" ref={modeDropdownRef}>
                                <button
                                    type="button"
                                    className="toolbar-dropdown-trigger"
                                    onClick={() => setIsModeDropdownOpen(!isModeDropdownOpen)}
                                    disabled={disabled}
                                >
                                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                        <polyline points="18 15 12 9 6 15"></polyline>
                                    </svg>
                                    <span>{activeMode.label}</span>
                                </button>
                                {isModeDropdownOpen && (
                                    <div className="toolbar-menu bottom-up">
                                        <div className="menu-header">Investigation Mode</div>
                                        {MODES.map(m => (
                                            <div
                                                key={m.id}
                                                className={`menu-item ${activeMode.id === m.id ? 'active' : ''}`}
                                                onClick={() => { onChatModeChange(m.id); setIsModeDropdownOpen(false) }}
                                            >
                                                <div className="item-title">{m.label}</div>
                                                <div className="item-desc">{m.desc}</div>
                                            </div>
                                        ))}
                                    </div>
                                )}
                            </div>

                        </div>

                        {activeMode.id !== 'sectionwise' && (
                            <div className="toolbar-right">
                                <button
                                    type="button"
                                    className="toolbar-btn send-btn-pill"
                                    onClick={handleSend}
                                    disabled={disabled || (!text.trim() && pendingFiles.length === 0)}
                                >
                                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                        <line x1="12" y1="19" x2="12" y2="5"></line>
                                        <polyline points="5 12 12 5 19 12"></polyline>
                                    </svg>
                                </button>
                            </div>
                        )}
                    </div>
                </div>

                <input
                    ref={fileRef}
                    type="file"
                    multiple
                    accept=".log,.txt,.pdf,.doc,.docx,.xls,.xlsx,.eml,.pcap,.pcapng,.csv,.json,.xml,.evtx,.auth"
                    style={{ display: 'none' }}
                    onChange={handleFileChange}
                />
                <p className="input-hint">
                    Drag & drop or attach: .pdf .docx .xlsx .eml .log .txt .json .pcap .csv
                </p>
            </div>
        </div>
    )
}
