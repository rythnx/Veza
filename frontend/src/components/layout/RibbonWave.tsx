import React from 'react'

interface RibbonWaveProps {
  className?: string
  opacity?: number
}

export const RibbonWave: React.FC<RibbonWaveProps> = ({ className = '', opacity = 0.9 }) => {
  return (
    <div
      className={`pointer-events-none absolute inset-0 overflow-hidden ${className}`}
      aria-hidden="true"
      style={{ opacity }}
    >
      <svg
        className="absolute inset-0 w-full h-full"
        viewBox="0 0 1600 1000"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        preserveAspectRatio="xMidYMid slice"
      >
        <defs>
          {/* Luminous Champagne Linear Gradients */}
          <linearGradient id="goldGradient1" x1="0%" y1="0%" x2="100%" y2="80%">
            <stop offset="0%" stopColor="#8A7250" stopOpacity="0" />
            <stop offset="18%" stopColor="#C8B89A" stopOpacity="0.3" />
            <stop offset="50%" stopColor="#F5EBE1" stopOpacity="0.75" />
            <stop offset="78%" stopColor="#DEC9B2" stopOpacity="0.45" />
            <stop offset="100%" stopColor="#6E5536" stopOpacity="0" />
          </linearGradient>

          <linearGradient id="goldGradient2" x1="100%" y1="10%" x2="0%" y2="90%">
            <stop offset="0%" stopColor="#FFF9F0" stopOpacity="0" />
            <stop offset="25%" stopColor="#F5EBE1" stopOpacity="0.85" />
            <stop offset="55%" stopColor="#D8C1A3" stopOpacity="0.55" />
            <stop offset="85%" stopColor="#C8B89A" stopOpacity="0.25" />
            <stop offset="100%" stopColor="#7A6546" stopOpacity="0" />
          </linearGradient>

          <linearGradient id="goldGradient3" x1="0%" y1="20%" x2="100%" y2="80%">
            <stop offset="0%" stopColor="#F5EBE1" stopOpacity="0" />
            <stop offset="30%" stopColor="#DEC9B2" stopOpacity="0.6" />
            <stop offset="70%" stopColor="#C8B89A" stopOpacity="0.4" />
            <stop offset="100%" stopColor="#8A7250" stopOpacity="0" />
          </linearGradient>

          {/* Ambient Warm Underglow Gradients */}
          <linearGradient id="ambientUnderglow" x1="0%" y1="100%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#1E1914" stopOpacity="0" />
            <stop offset="30%" stopColor="#C8B89A" stopOpacity="0.16" />
            <stop offset="65%" stopColor="#EAD8C3" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#6E5536" stopOpacity="0" />
          </linearGradient>

          <linearGradient id="upperAmbientGlow" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#8A7250" stopOpacity="0" />
            <stop offset="40%" stopColor="#C8B89A" stopOpacity="0.14" />
            <stop offset="80%" stopColor="#DEC9B2" stopOpacity="0.08" />
            <stop offset="100%" stopColor="#1E1914" stopOpacity="0" />
          </linearGradient>

          {/* Radial Atmospheric Lighting Hubs */}
          <radialGradient id="cornerGlowRight" cx="78%" cy="32%" r="58%">
            <stop offset="0%" stopColor="#C8B89A" stopOpacity="0.18" />
            <stop offset="40%" stopColor="#9E8562" stopOpacity="0.08" />
            <stop offset="100%" stopColor="#0B0908" stopOpacity="0" />
          </radialGradient>

          <radialGradient id="cornerGlowLeft" cx="22%" cy="35%" r="52%">
            <stop offset="0%" stopColor="#A88E68" stopOpacity="0.12" />
            <stop offset="45%" stopColor="#7A6546" stopOpacity="0.05" />
            <stop offset="100%" stopColor="#0B0908" stopOpacity="0" />
          </radialGradient>

          <radialGradient id="bottomCenterGlow" cx="48%" cy="85%" r="50%">
            <stop offset="0%" stopColor="#C8B89A" stopOpacity="0.14" />
            <stop offset="50%" stopColor="#8A7250" stopOpacity="0.06" />
            <stop offset="100%" stopColor="#0B0908" stopOpacity="0" />
          </radialGradient>

          {/* Gaussian Blur Filters */}
          <filter id="ultraSoftGlow" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="32" />
          </filter>
          <filter id="softGlow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="16" />
          </filter>
          <filter id="crispGlow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="5" />
          </filter>
        </defs>

        {/* Ambient atmospheric lighting hubs across the canvas */}
        <rect x="0" y="0" width="1600" height="1000" fill="url(#cornerGlowRight)" />
        <rect x="0" y="0" width="1600" height="1000" fill="url(#cornerGlowLeft)" />
        <rect x="0" y="0" width="1600" height="1000" fill="url(#bottomCenterGlow)" />

        {/* ==============================================================
            SYSTEM 1: PRIMARY DIAGONAL SWEEP (Rising from Lower-Left to Upper-Right)
            ============================================================== */}
        {/* Deep ambient wave fill */}
        <path
          d="M -100 860 C 250 940, 520 840, 850 810 C 1180 780, 1380 540, 1720 340 L 1720 1100 L -100 1100 Z"
          fill="url(#ambientUnderglow)"
          filter="url(#ultraSoftGlow)"
          opacity="0.65"
        />

        {/* Soft wide diffuse ribbon halo */}
        <path
          d="M -50 840 C 280 920, 540 820, 880 790 C 1220 760, 1400 520, 1720 330"
          stroke="url(#goldGradient1)"
          strokeWidth="72"
          strokeLinecap="round"
          fill="none"
          opacity="0.32"
          filter="url(#softGlow)"
        />

        {/* Medium ribbon body */}
        <path
          d="M -50 830 C 290 910, 550 810, 890 780 C 1230 750, 1400 510, 1720 320"
          stroke="url(#goldGradient1)"
          strokeWidth="20"
          strokeLinecap="round"
          fill="none"
          opacity="0.5"
          filter="url(#crispGlow)"
        />

        {/* Secondary parallel wave band */}
        <path
          d="M -50 860 C 310 930, 580 840, 920 810 C 1250 780, 1420 550, 1720 370"
          stroke="url(#goldGradient2)"
          strokeWidth="3.2"
          strokeLinecap="round"
          fill="none"
          opacity="0.55"
        />

        {/* Crisp primary luminous wave crest */}
        <path
          d="M -50 825 C 290 905, 550 805, 890 775 C 1230 745, 1400 505, 1720 315"
          stroke="url(#goldGradient2)"
          strokeWidth="2.8"
          strokeLinecap="round"
          fill="none"
          opacity="0.95"
        />

        {/* Fine highlight thread */}
        <path
          d="M -50 824 C 290 904, 550 804, 890 774 C 1230 744, 1400 504, 1720 314"
          stroke="#FFFFFF"
          strokeWidth="1.2"
          strokeLinecap="round"
          fill="none"
          opacity="0.8"
        />

        {/* ==============================================================
            SYSTEM 2: UPPER COUNTER-CURVE (Flowing across Upper-Left and Center)
            Brings atmospheric illumination to the profile and top desktop/mobile areas
            ============================================================== */}
        {/* Upper diffuse halo */}
        <path
          d="M -80 340 C 320 220, 680 320, 1020 420 C 1320 510, 1540 480, 1720 420"
          stroke="url(#upperAmbientGlow)"
          strokeWidth="56"
          strokeLinecap="round"
          fill="none"
          opacity="0.25"
          filter="url(#softGlow)"
        />

        {/* Upper illuminated curve */}
        <path
          d="M -80 330 C 330 210, 690 310, 1030 410 C 1330 500, 1550 470, 1720 410"
          stroke="url(#goldGradient3)"
          strokeWidth="14"
          strokeLinecap="round"
          fill="none"
          opacity="0.38"
          filter="url(#crispGlow)"
        />

        {/* Upper slender luminous wave crest */}
        <path
          d="M -80 325 C 330 205, 690 305, 1030 405 C 1330 495, 1550 465, 1720 405"
          stroke="url(#goldGradient2)"
          strokeWidth="2.4"
          strokeLinecap="round"
          fill="none"
          opacity="0.75"
        />

        {/* Upper fine highlight thread */}
        <path
          d="M -80 324 C 330 204, 690 304, 1030 404 C 1330 494, 1550 464, 1720 404"
          stroke="#FFFFFF"
          strokeWidth="0.9"
          strokeLinecap="round"
          fill="none"
          opacity="0.6"
        />

        {/* ==============================================================
            SYSTEM 3: CENTER AMBIENT ACCENT (Soft gentle wave across the midpoint)
            ============================================================== */}
        <path
          d="M -60 620 C 380 540, 760 630, 1150 620 C 1420 610, 1580 560, 1720 520"
          stroke="url(#goldGradient1)"
          strokeWidth="18"
          strokeLinecap="round"
          fill="none"
          opacity="0.22"
          filter="url(#softGlow)"
        />
        <path
          d="M -60 615 C 380 535, 760 625, 1150 615 C 1420 605, 1580 555, 1720 515"
          stroke="url(#goldGradient2)"
          strokeWidth="1.8"
          strokeLinecap="round"
          fill="none"
          opacity="0.5"
        />
      </svg>
    </div>
  )
}
