export default function TypingIndicator() {
    return (
        <div className="message-row">
            <div className="message-avatar agent">
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
                </svg>
            </div>
            <div className="message-bubble agent typing-bubble">
                <div className="typing-indicator">
                    <div className="typing-dot" />
                    <div className="typing-dot" />
                    <div className="typing-dot" />
                    <span className="typing-label">Cyrex is preparing a local answer</span>
                </div>
            </div>
        </div>
    )
}
