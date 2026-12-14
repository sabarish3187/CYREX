import { useEffect, useState } from 'react'
import StatusPill from './StatusPill'
import LiveDashboard from './LiveDashboard'
import Logo from './Logo'
import { api } from '../api/client'

export default function Sidebar({ currentSessionId, onNewSession, onSessionSelect, liveSteps, isLoading, reportPaths, onSend, sessionId, chatMode, perFileData, focusedFileIndex, onFocusFile, onPreviewReport }) {
    const [sessions, setSessions] = useState([])
    const [confirmDelete, setConfirmDelete] = useState(null)
    const [showInvestigationDetails, setShowInvestigationDetails] = useState(false)

    const handleDelete = async (e, sid) => {
        e.stopPropagation()
        if (confirmDelete === sid) {
            try {
                await api.deleteSession(sid)
                setSessions(prev => prev.filter(s => s.id !== sid))
                setConfirmDelete(null)
                if (sid === currentSessionId) onNewSession?.()
            } catch (err) {
                console.error('Delete failed:', err)
            }
        } else {
            setConfirmDelete(sid)
            setTimeout(() => setConfirmDelete(null), 3000)
        }
    }

    useEffect(() => {
        let mounted = true
        const load = async () => {
            try {
                const r = await api.sessions()
                if (mounted) setSessions(r.sessions || [])
            } catch {
                // ignore
            }
        }
        load()
        const interval = setInterval(load, 4000)
        return () => {
            mounted = false
            clearInterval(interval)
        }
    }, [currentSessionId, isLoading])

    return (
        <aside className="sidebar">
            <div className="sidebar-header">
                <div className="sidebar-logo">
                    <Logo size={42} />
                    <div>
                        <div className="sidebar-logo-text">Cyr<span>ex</span></div>
                    </div>
                </div>
                <button className="new-chat-btn" onClick={onNewSession}>
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                        <line x1="12" y1="5" x2="12" y2="19"></line>
                        <line x1="5" y1="12" x2="19" y2="12"></line>
                    </svg>
                    New Investigation
                </button>
            </div>

            <div className="sidebar-body">
                {/* Keep the main chat calm; deep forensic panels are opt-in. */}
                {chatMode !== 'ask' && isLoading && (
                    <section className="sidebar-live-summary">
                        <div className="sidebar-live-summary-copy">
                            <span className="sidebar-live-dot" aria-hidden />
                            <div>
                                <strong>Investigation in progress</strong>
                                <span>{liveSteps?.length || 0} local steps completed</span>
                            </div>
                        </div>
                        <button
                            type="button"
                            className="sidebar-details-toggle"
                            onClick={() => setShowInvestigationDetails(value => !value)}
                        >
                            {showInvestigationDetails ? 'Hide details' : 'Details'}
                        </button>
                    </section>
                )}

                {chatMode !== 'ask' && isLoading && showInvestigationDetails && (
                    <div className="sidebar-dashboard-wrapper sidebar-dashboard-wrapper--expanded">
                        {perFileData && perFileData.length > 0 && (
                            <div className="sidebar-file-list">
                                {perFileData.map((f, idx) => (
                                    <div
                                        key={idx}
                                        className={`sidebar-file-item ${idx === focusedFileIndex ? 'active' : ''}`}
                                    >
                                        <div className="sidebar-file-info">
                                            <span className="sidebar-file-badge">{f.file_type?.toUpperCase() || 'FILE'}</span>
                                            <span className="sidebar-file-name" title={f.file_name}>
                                                {f.file_name?.length > 20 ? f.file_name.slice(0, 19) + '…' : f.file_name}
                                            </span>
                                            <span className="sidebar-file-events">{f.event_count} ev</span>
                                        </div>
                                        <button
                                            className="sidebar-file-focus-btn"
                                            onClick={() => onFocusFile?.(idx)}
                                            title={`View file ${idx + 1} in dashboard`}
                                        >
                                            {idx === focusedFileIndex ? '●' : '○'}
                                        </button>
                                    </div>
                                ))}
                            </div>
                        )}
                        <LiveDashboard
                            steps={liveSteps || []}
                            isLoading={isLoading}
                            reportPaths={reportPaths}
                            onSend={onSend}
                            sessionId={sessionId}
                            perFileData={perFileData}
                            focusedFileIndex={focusedFileIndex}
                            onPreviewReport={onPreviewReport}
                        />
                    </div>
                )}

                <div className="sidebar-section">Recent investigations</div>
                <div className="sidebar-sessions-list">
                    {sessions.length === 0 && (
                        <div style={{ padding: '12px 6px', color: 'var(--text-muted)', fontSize: 11, fontStyle: 'italic' }}>
                            No history found.
                        </div>
                    )}
                    {sessions.map(s => (
                        <div
                            key={s.id}
                            className={`session-item ${s.id === currentSessionId ? 'active' : ''}`}
                            onClick={() => onSessionSelect?.(s.id)}
                        >
                            <div className="session-item-row">
                                <div className="session-item-info">
                                    <div className="session-item-title">
                                        {s.title || `Session ${s.id.slice(0, 8)}`}
                                        {s.last_message_source === 'whatsapp' && (
                                            <span style={{ marginLeft: 6, color: 'var(--low)', fontSize: 9, fontWeight: 700 }}>
                                                WA
                                            </span>
                                        )}
                                    </div>
                                    <div className="session-item-meta">
                                        {s.file_count} file{s.file_count !== 1 ? 's' : ''} • {s.message_count} msgs
                                        {s.has_report && ' • Report'}
                                    </div>
                                </div>
                                <button
                                    className={`session-delete-btn ${confirmDelete === s.id ? 'confirm' : ''}`}
                                    onClick={(e) => handleDelete(e, s.id)}
                                >
                                    {confirmDelete === s.id ? 'Delete?' : (
                                        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                                            <polyline points="3 6 5 6 21 6"></polyline>
                                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
                                        </svg>
                                    )}
                                </button>
                            </div>
                        </div>
                    ))}
                </div>
            </div>

            <StatusPill />
        </aside>
    )
}
