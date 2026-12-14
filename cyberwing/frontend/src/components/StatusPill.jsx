import { useEffect, useState } from 'react'
import { api } from '../api/client'

export default function StatusPill() {
    const [status, setStatus] = useState(null)

    useEffect(() => {
        const check = async () => {
            try {
                const s = await api.status()
                setStatus(s)
            } catch {
                setStatus({ ollama: 'disconnected' })
            }
        }
        check()
        const interval = setInterval(check, 10000)
        return () => clearInterval(interval)
    }, [])

    const isOnline = status?.ollama === 'connected'
    const model = status?.model || 'qwen2.5'
    const toolCount = status?.tool_count || 12
    const sessionCount = status?.sessions || 0

    return (
        <div className="status-pill">
            <div className={`status-dot ${isOnline ? '' : 'offline'}`} />
            <span className="status-model">
                {isOnline ? model : 'local analysis'}
            </span>
            <span className="status-sep">·</span>
            <span className="status-offline-badge">offline</span>
            <span className="status-sep">·</span>
            <span className="status-tools">{toolCount} tools</span>
            <span className="status-sep">·</span>
            <span className="status-shield">
                <svg width="9" height="9" viewBox="0 0 100 108" fill="none">
                    <path d="M50 5 L85 19 L87 51 Q84 78 50 97 Q16 78 13 51 L15 19 Z" stroke="currentColor" strokeWidth="10" strokeLinejoin="round" fill="none" />
                    <circle cx="50" cy="51" r="16" stroke="currentColor" strokeWidth="7" fill="none" />
                    <circle cx="50" cy="51" r="6" fill="currentColor" />
                </svg>
                private
            </span>
        </div>
    )
}
