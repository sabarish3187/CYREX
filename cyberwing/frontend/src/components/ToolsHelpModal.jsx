import { useState, useEffect, useRef } from 'react'

const TOOLS = [
    {
        name: 'Log Parser',
        trigger: 'Auto on .log / .txt / .evtx / .xml',
        what: 'Reads and normalises raw log files — syslog, Apache/Nginx access logs, Windows Event logs, auth logs. Extracts timestamps, severity, source IPs, and event types into structured events.',
        why: 'Raw logs are thousands of lines of noise. This tool strips them down to the security-relevant events the AI can actually reason over.',
    },
    {
        name: 'IOC Extractor',
        trigger: 'Auto after any file parse',
        what: 'Scans parsed text for Indicators of Compromise — IPv4/IPv6 addresses, MD5/SHA1/SHA256 hashes, domain names, URLs, CVE IDs, email addresses, and file paths.',
        why: 'IOCs are the fingerprints of an attack. Extracting them gives you a concrete list of things to search for in threat intel and block at your firewall.',
    },
    {
        name: 'PCAP Analyzer',
        trigger: 'Auto on .pcap / .pcapng files',
        what: 'Parses network capture files to identify conversations, protocols, port usage, DNS queries, HTTP requests, and suspicious traffic patterns like C2 beaconing or large data transfers.',
        why: 'Network captures are the ground truth of what actually left your network. This surfaces exfiltration, lateral movement, and command-and-control traffic.',
    },
    {
        name: 'PDF Reader',
        trigger: 'Auto on .pdf files',
        what: 'Extracts text and metadata from PDF documents — incident reports, threat intel feeds, court orders, forensic images. Handles scanned PDFs with OCR fallback.',
        why: 'Many threat reports and legal notices are PDFs. This makes their content searchable and correlatable with your live evidence.',
    },
    {
        name: 'CSV Analyzer',
        trigger: 'Auto on .csv files',
        what: 'Parses structured CSV data — firewall exports, SIEM dumps, VoIP CDRs, network flow data. Detects anomalies, brute-force patterns, and high-frequency source IPs.',
        why: 'Structured data exports from security tools often contain the most precise timing and volume information needed to prove an attack pattern.',
    },
    {
        name: 'Timeline Builder',
        trigger: 'Auto after log/event parsing',
        what: 'Sorts all events chronologically, deduplicates overlapping entries, and maps each event to a MITRE ATT&CK phase (Recon → Initial Access → Execution → Exfiltration). Produces a kill-chain summary.',
        why: 'Attackers operate in stages. The timeline turns a pile of timestamped events into a story showing exactly how the attack unfolded.',
    },
    {
        name: 'Risk Scorer',
        trigger: 'Auto after timeline/IOC analysis',
        what: 'Scores the incident 0–100 based on detected attack phases, IOC severity, presence of C2 traffic, privilege escalation indicators, and data exfiltration signals. Returns CRITICAL / HIGH / MEDIUM / LOW.',
        why: 'Gives you and your stakeholders an instant, defensible severity rating so you can prioritise response effort and escalation.',
    },
    {
        name: 'Law Matcher',
        trigger: 'Auto after risk scoring',
        what: 'Maps findings to applicable Indian cyber laws (IT Act 2000, DPDP Act, CERT-In Directions) and international frameworks (GDPR, HIPAA, PCI-DSS). Cites specific sections.',
        why: 'Regulatory compliance and incident notification obligations kick in immediately after a breach. This tells you exactly which laws apply and what your obligations are.',
    },
    {
        name: 'GeoIP Lookup',
        trigger: 'On request or when external IPs found',
        what: 'Resolves IP addresses to country, ISP, ASN, and hosting provider. Flags known Tor exit nodes, VPN providers, and bulletproof hosting services used by attackers.',
        why: 'Attribution matters. Knowing that traffic came from a Russian hosting provider using Tor paints a very different picture than traffic from a corporate office.',
    },
    {
        name: 'Evidence Search',
        trigger: 'On follow-up questions',
        what: 'Uses semantic vector search over all indexed evidence in your session. Ask "find all failed SSH attempts from 10.x.x.x" and it returns the most relevant evidence chunks.',
        why: 'When you have multiple large files, keyword search misses context. Semantic search understands meaning — "brute force" matches "repeated auth failures" even without exact wording.',
    },
    {
        name: 'Report Generator',
        trigger: 'When you ask for a report / PDF / DOCX',
        what: 'Generates a professional forensic investigation report with proper headings, IOC tables, MITRE attack timeline, risk chart, legal references, and recommendations. Outputs PDF + DOCX + Excel.',
        why: 'Investigations need documentation for legal proceedings, management briefings, and regulatory filings. This produces a court-ready, properly formatted report in seconds.',
    },
]

export default function ToolsHelpModal() {
    const [open, setOpen] = useState(false)
    const [active, setActive] = useState(0)
    const modalRef = useRef()

    useEffect(() => {
        if (!open) return
        const handleKey = (e) => { if (e.key === 'Escape') setOpen(false) }
        const handleClick = (e) => {
            if (modalRef.current && !modalRef.current.contains(e.target)) setOpen(false)
        }
        document.addEventListener('keydown', handleKey)
        document.addEventListener('mousedown', handleClick)
        return () => {
            document.removeEventListener('keydown', handleKey)
            document.removeEventListener('mousedown', handleClick)
        }
    }, [open])

    return (
        <>
            <button
                className="thm-trigger"
                onClick={() => setOpen(true)}
                title="AI Investigation Tools"
                aria-label="What do the tools do?"
            >
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
                    <circle cx="12" cy="12" r="10" />
                    <path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3" />
                    <line x1="12" y1="17" x2="12.01" y2="17" />
                </svg>
                Tools
            </button>

            {open && (
                <div className="thm-overlay" role="dialog" aria-modal="true">
                    <div className="thm-modal" ref={modalRef}>
                        {/* Header */}
                        <div className="thm-header">
                            <div className="thm-header-left">
                                <div className="thm-title">AI Investigation Tools</div>
                                <div className="thm-subtitle">11 tools · what each one does and when it runs</div>
                            </div>
                            <button className="thm-close" onClick={() => setOpen(false)} aria-label="Close">
                                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                                    <line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" />
                                </svg>
                            </button>
                        </div>

                        <div className="thm-body">
                            {/* Left — tool list */}
                            <div className="thm-list">
                                {TOOLS.map((t, i) => (
                                    <button
                                        key={t.name}
                                        className={`thm-item ${active === i ? 'active' : ''}`}
                                        onClick={() => setActive(i)}
                                    >
                                        <span className="thm-item-num">{String(i + 1).padStart(2, '0')}</span>
                                        <span className="thm-item-name">{t.name}</span>
                                    </button>
                                ))}
                            </div>

                            {/* Right — detail */}
                            <div className="thm-detail">
                                <div className="thm-detail-name">{TOOLS[active].name}</div>
                                <div className="thm-trigger-row">
                                    <span className="thm-trigger-dot" />
                                    <span className="thm-trigger-label">{TOOLS[active].trigger}</span>
                                </div>

                                <div className="thm-section">
                                    <div className="thm-section-label">WHAT IT DOES</div>
                                    <p className="thm-section-text">{TOOLS[active].what}</p>
                                </div>

                                <div className="thm-section">
                                    <div className="thm-section-label">WHY IT MATTERS</div>
                                    <p className="thm-section-text">{TOOLS[active].why}</p>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            )}

            <style>{`
                @keyframes thm-fade {
                    from { opacity: 0; }
                    to   { opacity: 1; }
                }
                @keyframes thm-slide {
                    from { opacity: 0; transform: translateY(10px) scale(0.98); }
                    to   { opacity: 1; transform: translateY(0) scale(1); }
                }

                /* Trigger button — top bar */
                .thm-trigger {
                    display: inline-flex; align-items: center; gap: 5px;
                    padding: 5px 11px;
                    background: rgba(255,255,255,0.05);
                    border: 1px solid rgba(255,255,255,0.1);
                    border-radius: 8px;
                    color: rgba(255,255,255,0.55);
                    font-size: 11.5px;
                    font-weight: 500;
                    cursor: pointer;
                    letter-spacing: 0.2px;
                    transition: background 0.15s, border-color 0.15s, color 0.15s;
                    white-space: nowrap;
                }
                .thm-trigger:hover {
                    background: rgba(255,255,255,0.09);
                    border-color: rgba(255,255,255,0.18);
                    color: rgba(255,255,255,0.85);
                }

                /* Full-screen centered overlay */
                .thm-overlay {
                    position: fixed; inset: 0;
                    background: rgba(0,0,0,0.72);
                    backdrop-filter: blur(6px);
                    -webkit-backdrop-filter: blur(6px);
                    display: flex; align-items: center; justify-content: center;
                    z-index: 9000;
                    animation: thm-fade 0.18s ease;
                }

                /* Modal card */
                .thm-modal {
                    width: 780px; max-width: 94vw;
                    max-height: 82vh;
                    background: rgba(16,16,18,0.98);
                    border: 1px solid rgba(255,255,255,0.1);
                    border-radius: 18px;
                    display: flex; flex-direction: column;
                    overflow: hidden;
                    box-shadow: 0 32px 80px rgba(0,0,0,0.7), inset 0 1px 0 rgba(255,255,255,0.06);
                    animation: thm-slide 0.22s cubic-bezier(0.16,1,0.3,1);
                }

                /* Header */
                .thm-header {
                    display: flex; align-items: center; justify-content: space-between;
                    padding: 20px 24px 18px;
                    border-bottom: 1px solid rgba(255,255,255,0.07);
                    flex-shrink: 0;
                }
                .thm-title {
                    font-size: 15px; font-weight: 700;
                    color: rgba(255,255,255,0.92);
                    letter-spacing: -0.2px;
                }
                .thm-subtitle {
                    font-size: 11px;
                    color: rgba(255,255,255,0.3);
                    margin-top: 3px;
                }
                .thm-close {
                    width: 28px; height: 28px;
                    display: flex; align-items: center; justify-content: center;
                    border-radius: 8px;
                    background: rgba(255,255,255,0.05);
                    border: 1px solid rgba(255,255,255,0.08);
                    color: rgba(255,255,255,0.4);
                    cursor: pointer;
                    transition: background 0.15s, color 0.15s;
                }
                .thm-close:hover { background: rgba(255,255,255,0.1); color: rgba(255,255,255,0.85); }

                /* Body: two-column layout */
                .thm-body {
                    display: flex; flex: 1; overflow: hidden;
                }

                /* Left tool list */
                .thm-list {
                    width: 190px; flex-shrink: 0;
                    border-right: 1px solid rgba(255,255,255,0.07);
                    overflow-y: auto;
                    padding: 10px 8px;
                    display: flex; flex-direction: column; gap: 2px;
                }
                .thm-list::-webkit-scrollbar { width: 4px; }
                .thm-list::-webkit-scrollbar-track { background: transparent; }
                .thm-list::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.1); border-radius: 4px; }

                .thm-item {
                    display: flex; align-items: center; gap: 9px;
                    padding: 8px 10px;
                    border-radius: 8px;
                    border: none;
                    background: transparent;
                    color: rgba(255,255,255,0.45);
                    font-size: 12px;
                    text-align: left;
                    cursor: pointer;
                    transition: background 0.12s, color 0.12s;
                    width: 100%;
                }
                .thm-item:hover {
                    background: rgba(255,255,255,0.05);
                    color: rgba(255,255,255,0.75);
                }
                .thm-item.active {
                    background: rgba(255,255,255,0.08);
                    color: rgba(255,255,255,0.92);
                }

                .thm-item-num {
                    font-family: "JetBrains Mono", "SF Mono", monospace;
                    font-size: 9.5px;
                    color: rgba(255,255,255,0.2);
                    flex-shrink: 0;
                    min-width: 18px;
                }
                .thm-item.active .thm-item-num { color: rgba(255,255,255,0.4); }

                .thm-item-name { font-weight: 500; }

                /* Right detail panel */
                .thm-detail {
                    flex: 1; overflow-y: auto;
                    padding: 24px 28px;
                    display: flex; flex-direction: column; gap: 20px;
                }
                .thm-detail::-webkit-scrollbar { width: 4px; }
                .thm-detail::-webkit-scrollbar-track { background: transparent; }
                .thm-detail::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.08); border-radius: 4px; }

                .thm-detail-name {
                    font-size: 20px; font-weight: 700;
                    color: rgba(255,255,255,0.92);
                    letter-spacing: -0.4px;
                    line-height: 1.2;
                }

                .thm-trigger-row {
                    display: flex; align-items: center; gap: 7px;
                }
                .thm-trigger-dot {
                    width: 6px; height: 6px;
                    border-radius: 50%;
                    background: rgba(255,255,255,0.6);
                    flex-shrink: 0;
                }
                .thm-trigger-label {
                    font-size: 11px; font-weight: 500;
                    color: rgba(255,255,255,0.4);
                    font-family: "JetBrains Mono", "SF Mono", monospace;
                }

                .thm-section { display: flex; flex-direction: column; gap: 8px; }

                .thm-section-label {
                    font-size: 9px; font-weight: 700;
                    letter-spacing: 1.8px;
                    color: rgba(255,255,255,0.25);
                }

                .thm-section-text {
                    font-size: 13px; line-height: 1.7;
                    color: rgba(255,255,255,0.6);
                    margin: 0;
                }

                /* Divider between sections */
                .thm-section + .thm-section {
                    padding-top: 18px;
                    border-top: 1px solid rgba(255,255,255,0.06);
                }
            `}</style>
        </>
    )
}
