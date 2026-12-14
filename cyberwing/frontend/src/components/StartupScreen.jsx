import { useEffect, useState } from 'react'
import Logo from './Logo'

const STEPS = [
    { id: 'backend',   label: 'Connecting to backend',   sub: 'Cyrex API handshake' },
    { id: 'model',     label: 'Loading Qwen 2.5 model',  sub: 'Local AI on Apple Silicon' },
    { id: 'knowledge', label: 'Seeding knowledge base',  sub: 'Vector store initialising' },
    { id: 'ready',     label: 'All systems operational', sub: 'Cyrex is ready' },
]

export default function StartupScreen({ onReady }) {
    const [activeStep, setActiveStep] = useState(0)
    const [retryCount, setRetryCount] = useState(0)
    const [dots, setDots] = useState('')

    useEffect(() => {
        const id = setInterval(() => setDots(d => d.length >= 3 ? '' : d + '.'), 420)
        return () => clearInterval(id)
    }, [])

    useEffect(() => {
        let cancelled = false
        let timer

        const probe = async () => {
            try {
                const res = await fetch('/api/status', { cache: 'no-store' })
                if (!res.ok) throw new Error('not ok')
                if (!cancelled) {
                    setActiveStep(1)
                    timer = setTimeout(() => {
                        if (!cancelled) setActiveStep(2)
                        timer = setTimeout(() => {
                            if (!cancelled) setActiveStep(3)
                            timer = setTimeout(() => {
                                if (!cancelled) onReady()
                            }, 700)
                        }, 700)
                    }, 600)
                }
            } catch {
                if (!cancelled) {
                    setRetryCount(c => c + 1)
                    timer = setTimeout(probe, 1500)
                }
            }
        }

        probe()
        return () => { cancelled = true; clearTimeout(timer) }
    }, [onReady])

    return (
        <div className="su-overlay">
            <div className="su-card">
                {/* Brand */}
                <div className="su-brand">
                    <Logo size={64} style={{ filter: 'drop-shadow(0 0 10px rgba(255,255,255,0.22))' }} />
                    <div className="su-brand-text">
                        <div className="su-title">CYREX</div>
                        <div className="su-subtitle">Cyrex · AI Forensic Agent</div>
                    </div>
                </div>

                <div className="su-divider" />

                {/* Steps */}
                <div className="su-steps">
                    {STEPS.map((step, i) => {
                        const done = i < activeStep
                        const active = i === activeStep
                        return (
                            <div key={step.id} className={`su-step ${done ? 'done' : active ? 'active' : 'pending'}`}>
                                <div className="su-step-dot">
                                    {done
                                        ? <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12" /></svg>
                                        : active
                                            ? <div className="su-spinner" />
                                            : <div className="su-idle-dot" />
                                    }
                                </div>
                                <div className="su-step-body">
                                    <div className="su-step-label">
                                        {step.label}
                                        {active && <span className="su-dots">{dots}</span>}
                                    </div>
                                    <div className="su-step-sub">{step.sub}</div>
                                </div>
                            </div>
                        )
                    })}
                </div>

                {/* Status bar */}
                <div className="su-status">
                    {activeStep === 0
                        ? retryCount > 0
                            ? `Backend unreachable — retrying (${retryCount})${dots}`
                            : `Waiting for backend${dots}`
                        : activeStep < 3
                            ? `Initialising${dots}`
                            : 'Ready'
                    }
                </div>

                <div className="su-offline">
                    <svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                        <rect x="3" y="11" width="18" height="11" rx="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" />
                    </svg>
                    Fully offline · No data leaves your machine
                </div>
            </div>

            <style>{`
                @keyframes su-spin { to { transform: rotate(360deg); } }
                @keyframes su-fadein {
                    from { opacity: 0; transform: translateY(16px); }
                    to   { opacity: 1; transform: translateY(0); }
                }

                .su-overlay {
                    position: fixed; inset: 0;
                    background: var(--bg-0, #0a0c10);
                    display: flex; align-items: center; justify-content: center;
                    z-index: 9999;
                    font-family: "Inter", "Segoe UI", system-ui, sans-serif;
                }

                .su-card {
                    width: 390px; max-width: 92vw;
                    background: rgba(255,255,255,0.03);
                    border: 1px solid rgba(255,255,255,0.09);
                    border-radius: 18px;
                    padding: 34px 38px;
                    display: flex; flex-direction: column; gap: 22px;
                    backdrop-filter: blur(24px);
                    -webkit-backdrop-filter: blur(24px);
                    animation: su-fadein 0.45s cubic-bezier(0.16, 1, 0.3, 1);
                }

                .su-brand {
                    display: flex; align-items: center; gap: 14px;
                }

                .su-brand-text { display: flex; flex-direction: column; gap: 3px; }

                .su-title {
                    font-size: 17px; font-weight: 800;
                    letter-spacing: 2.8px;
                    color: rgba(255,255,255,0.92);
                }

                .su-subtitle {
                    font-size: 10px;
                    color: rgba(255,255,255,0.32);
                    letter-spacing: 0.4px;
                }

                .su-divider {
                    height: 1px;
                    background: linear-gradient(90deg, transparent, rgba(255,255,255,0.1), transparent);
                }

                .su-steps { display: flex; flex-direction: column; gap: 15px; }

                .su-step {
                    display: flex; align-items: flex-start; gap: 11px;
                    transition: opacity 0.3s ease;
                }
                .su-step.pending { opacity: 0.28; }
                .su-step.done    { opacity: 0.55; }
                .su-step.active  { opacity: 1; }

                .su-step-dot {
                    width: 20px; height: 20px;
                    border-radius: 50%;
                    display: flex; align-items: center; justify-content: center;
                    flex-shrink: 0; margin-top: 2px;
                    transition: all 0.3s ease;
                }
                .su-step.done .su-step-dot {
                    background: rgba(255,255,255,0.1);
                    border: 1px solid rgba(255,255,255,0.25);
                    color: rgba(255,255,255,0.85);
                }
                .su-step.active .su-step-dot {
                    background: rgba(255,255,255,0.07);
                    border: 1px solid rgba(255,255,255,0.2);
                }
                .su-step.pending .su-step-dot {
                    background: rgba(255,255,255,0.04);
                    border: 1px solid rgba(255,255,255,0.08);
                }

                .su-spinner {
                    width: 9px; height: 9px;
                    border: 2px solid rgba(255,255,255,0.12);
                    border-top-color: rgba(255,255,255,0.75);
                    border-radius: 50%;
                    animation: su-spin 0.75s linear infinite;
                }

                .su-idle-dot {
                    width: 4px; height: 4px;
                    border-radius: 50%;
                    background: rgba(255,255,255,0.2);
                }

                .su-step-body { display: flex; flex-direction: column; gap: 2px; }

                .su-step-label {
                    font-size: 12.5px; font-weight: 500;
                    color: rgba(255,255,255,0.88);
                }
                .su-step.pending .su-step-label { color: rgba(255,255,255,0.3); }
                .su-step.done .su-step-label    { color: rgba(255,255,255,0.5); }

                .su-dots {
                    font-size: 12.5px;
                    color: rgba(255,255,255,0.45);
                    min-width: 18px;
                    display: inline;
                }

                .su-step-sub {
                    font-size: 10px;
                    color: rgba(255,255,255,0.22);
                }

                .su-status {
                    font-size: 11px;
                    color: rgba(255,255,255,0.3);
                    text-align: center;
                    border-top: 1px solid rgba(255,255,255,0.06);
                    padding-top: 14px;
                    min-height: 14px;
                }

                .su-offline {
                    display: flex; align-items: center; justify-content: center; gap: 5px;
                    font-size: 9.5px;
                    color: rgba(255,255,255,0.2);
                    letter-spacing: 0.3px;
                }
            `}</style>
        </div>
    )
}
