/**
 * MITRE ATT&CK Tactic Heatmap
 * Compact strip showing which tactics were detected in the current investigation.
 */

const TACTICS = [
  { id: 'TA0043', name: 'Recon',        aliases: ['reconnaissance', 'recon'] },
  { id: 'TA0042', name: 'Resource Dev', aliases: ['resource development'] },
  { id: 'TA0001', name: 'Init Access',  aliases: ['initial access', 'init access'] },
  { id: 'TA0002', name: 'Execution',    aliases: ['execution'] },
  { id: 'TA0003', name: 'Persistence',  aliases: ['persistence'] },
  { id: 'TA0004', name: 'Priv Esc',     aliases: ['privilege escalation', 'priv esc'] },
  { id: 'TA0005', name: 'Def Evasion',  aliases: ['defense evasion', 'def evasion', 'evasion'] },
  { id: 'TA0006', name: 'Cred Access',  aliases: ['credential access', 'cred access', 'credential'] },
  { id: 'TA0007', name: 'Discovery',    aliases: ['discovery'] },
  { id: 'TA0008', name: 'Lateral Mov',  aliases: ['lateral movement', 'lateral mov'] },
  { id: 'TA0009', name: 'Collection',   aliases: ['collection'] },
  { id: 'TA0011', name: 'C2',           aliases: ['command and control', 'command & control', 'c2', 'c&c', 'beaconing'] },
  { id: 'TA0010', name: 'Exfil',        aliases: ['exfiltration', 'exfil'] },
  { id: 'TA0040', name: 'Impact',       aliases: ['impact', 'ransomware', 'destruction', 'disruption'] },
]

function matchesTactic(tactic, detectedPhases) {
  const lower = detectedPhases.map(p => p.toLowerCase())
  return tactic.aliases.some(alias =>
    lower.some(phase => phase.includes(alias) || alias.includes(phase.split(' ')[0]))
  )
}

export default function AttackHeatmap({ attackPhases }) {
  if (!attackPhases || attackPhases.length === 0) return null

  const detectedCount = TACTICS.filter(t => matchesTactic(t, attackPhases)).length

  return (
    <div className="heatmap-wrapper">
      <div className="heatmap-header">
        <span className="ldv2-header-label" style={{ marginBottom: 0 }}>MITRE ATT&amp;CK</span>
        <span className="heatmap-count">{detectedCount}/{TACTICS.length} tactics</span>
      </div>
      <div className="heatmap-grid">
        {TACTICS.map(tactic => {
          const hit = matchesTactic(tactic, attackPhases)
          return (
            <div
              key={tactic.id}
              className={`heatmap-cell ${hit ? 'hit' : 'miss'}`}
              title={`${tactic.id}: ${tactic.name}${hit ? ' — DETECTED' : ''}`}
            >
              <span className="heatmap-cell-name">{tactic.name}</span>
              {hit && <span className="heatmap-cell-dot" />}
            </div>
          )
        })}
      </div>
    </div>
  )
}
