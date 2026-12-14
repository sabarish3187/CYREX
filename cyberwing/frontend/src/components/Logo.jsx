import logoImg from '../assets/logo.png'

/**
 * CyberWing premium logo — High Fidelity Version.
 * Uses the exact provided image for maximum detail and texture.
 */
export default function Logo({ size, style = {}, className = "" }) {
    return (
        <img
            src={logoImg}
            alt="Cyrex Logo"
            className={className}
            style={{ 
                width: size ? (typeof size === 'number' ? `${size}px` : size) : '32px',
                height: size ? (typeof size === 'number' ? `${size}px` : size) : '32px',
                filter: 'drop-shadow(0 0 12px rgba(255,255,255,0.15))',
                flexShrink: 0, 
                transition: 'transform 0.3s ease',
                objectFit: 'contain',
                ...style 
            }}
            onMouseEnter={(e) => e.currentTarget.style.transform = 'scale(1.05)'}
            onMouseLeave={(e) => e.currentTarget.style.transform = 'scale(1)'}
        />
    )
}


