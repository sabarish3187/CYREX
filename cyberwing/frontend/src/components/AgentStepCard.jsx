const STEP_CONFIG = {
    think: { label: 'Think', className: 'think' },
    act: { label: 'Tool', className: 'act' },
    observe: { label: 'Result', className: 'observe' },
    error: { label: 'Error', className: 'error' },
}

export default function AgentStepCard({ step }) {
    const config = STEP_CONFIG[step.type] || STEP_CONFIG.think

    // Format the content to be a clean "title"
    // e.g. "Python → parse_logs(path='...')" -> "Running **parse_logs**"
    let displayTitle = step.content
    if (step.type === 'act') {
        const actionMatch = step.content.replace('Python → ', '').match(/^([a-z_]+)\(/i)
        if (actionMatch) {
            displayTitle = <span>Running <b>{actionMatch[1]}</b></span>
        }
    } else if (step.type === 'think') {
        displayTitle = <span><i>{step.content}</i></span>
    } else if (step.type === 'observe') {
        // Result steps are often long, just show a summary
        displayTitle = <span>Result: <b>{step.content.slice(0, 50)}...</b></span>
    }

    return (
        <div className="agent-step-card">
            <span className={`step-type-badge ${config.className}`}>
                {config.label}
            </span>
            <div className="step-title">
                {displayTitle}
            </div>
            {step.step > 0 && <span className="step-number">#{step.step}</span>}
        </div>
    )
}
