// Decorative isometric brand mark. The shield is not a protection status.
export function ShieldArt() {
  return (
    <svg className="shieldArt" viewBox="0 0 400 178" aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id="glass" x2="0.9" y2="0.8">
          <stop stopColor="#b8fff2" />
          <stop offset=".44" stopColor="#20d3b7" />
          <stop offset="1" stopColor="#008c83" />
        </linearGradient>
        <linearGradient id="edge" x1="0" x2=".64" y2="1">
          <stop stopColor="white" />
          <stop offset=".46" stopColor="#93fbea" />
          <stop offset="1" stopColor="#009e91" />
        </linearGradient>
        <linearGradient id="surface" x1="0" x2=".7" y2="1">
          <stop stopColor="#e9fffe" />
          <stop offset="1" stopColor="#8ce2d4" />
        </linearGradient>
        <linearGradient id="plinth">
          <stop stopColor="#7bd6cb" />
          <stop offset=".45" stopColor="#b0eee1" />
          <stop offset=".51" stopColor="#51c3b5" />
          <stop offset="1" stopColor="#15b19f" />
        </linearGradient>
        <linearGradient id="circuit" x1="0" x2="1">
          <stop stopColor="#49bea7" stopOpacity="0" />
          <stop offset=".36" stopColor="#49bea7" />
          <stop offset="1" stopColor="#82dccb" />
        </linearGradient>
        <radialGradient id="aura">
          <stop stopColor="#23ceb6" stopOpacity=".27" />
          <stop offset="1" stopColor="#26c6b3" stopOpacity="0" />
        </radialGradient>
        <pattern id="lattice" patternUnits="userSpaceOnUse" width="56" height="28">
          <path d="M0 14 28 0 56 14 28 28Z" stroke="#49baa7" strokeWidth=".6" fill="none" opacity=".24" />
        </pattern>
        <g id="miniBlock" stroke="#fff" strokeWidth=".65" strokeLinejoin="round">
          <path fill="#acede2" d="m0 0 15-8 15 8-15 8Z" />
          <path fill="#71dac9" d="m0 0 15 8v17L0 17Z" />
          <path fill="#20b9a6" d="M15 8 30 0v17l-15 8Z" />
        </g>
        <path id="crest" d="M0-58C15-48 30-44 50-41V-7Q50 33 0 61Q-50 34-50-7V-41C-30-44-15-48 0-58Z" />
        <path id="plate" d="M-91-3-9-44Q0-48 9-44L91-3Q100 2 91 7L9 48Q0 52-9 48L-91 7Q-100 2-91-3Z" />
        <filter id="glow" x="-50%" y="-50%" width="200%" height="220%">
          <feGaussianBlur stdDeviation="5" />
        </filter>
      </defs>
      <ellipse cx="231" cy="112" rx="179" ry="115" fill="url(#aura)" />
      <path d="M0 0H400V178H0z" fill="url(#lattice)" />
      <g fill="none" stroke="url(#circuit)" strokeWidth="1.3">
        <path d="M0 49 101 100 144 78 226 120 334 66 427 113M0 135 80 95 136 123 210 86 309 135 418 81" />
        <path d="M18 3 97 43 125 29 218 75 307 30 399 76M31 171 122 125 178 153 235 125 354 185M200 110 101 60 25 98" />
        <path
          strokeDasharray="3 3"
          d="M68 173 82 166 162 166 222 136 272 161 353 121 389 139 M145 0 245 50 347 0"
        />
      </g>
      {[
        [101, 100],
        [146, 40],
        [125, 29],
        [334, 66],
        [353, 121],
        [178, 153],
        [82, 166],
        [309, 135],
        [307, 30],
        [101, 60],
        [378, 101],
      ].map(([x, y]) => (
        <circle key={x} cx={x} cy={y} r={3.3} fill="#37cbb4" stroke="#fff" strokeWidth={1.4} />
      ))}
      <g transform="translate(231 120)">
        <use href="#plate" y="14" fill="#0d9884" opacity=".23" filter="url(#glow)" />
        <use href="#plate" y="7" fill="url(#plinth)" stroke="#62cdba" />
        <use href="#plate" fill="url(#surface)" stroke="#ffffff" strokeWidth="1.4" />
        <use href="#plate" y="-8" transform="scale(.84)" fill="#87decf" stroke="#2aae9c" strokeWidth=".8" />
        <use href="#plate" y="-14" transform="scale(.84)" fill="#e8fffb" stroke="white" strokeWidth="1.7" />
        <ellipse cy="-9" rx="56" ry="22" fill="#a1e6dc" opacity=".66" />
        <ellipse cy="-9" rx="49" ry="18" fill="none" stroke="white" strokeWidth="1.5" />
        <ellipse cy="-11" rx="36" ry="11" fill="#02a588" filter="url(#glow)" opacity=".48" />
      </g>
      <g transform="translate(229 66) skewY(-5) scale(.91 .88)">
        <use href="#crest" x="9" y="2" fill="#008d85" stroke="#269e96" strokeWidth="2" />
        <use href="#crest" x="5" fill="url(#edge)" stroke="#7ce1d5" strokeWidth="2" />
        <use href="#crest" fill="url(#glass)" stroke="#fff" strokeWidth="2.2" />
        <use
          href="#crest"
          transform="scale(.89)"
          fill="none"
          stroke="#d5fffd"
          opacity=".88"
          strokeWidth="1.6"
        />
        <path d="M0-52Q-20-39-44-36V-6Q-45 26 0 54Z" fill="#fff" opacity=".12" />
        <path d="m-25-19 15 2L0-5 10-17 25-19 7 3 21 20 8 18 0 9-8 18-21 20-7 3z" fill="#fff" />
        <path d="m0-34 13 4L0-15-13-30z" fill="#c1fff4" />
      </g>
      <use href="#miniBlock" transform="translate(118 60) scale(.9)" />
      <use href="#miniBlock" transform="translate(325 82) scale(1.14)" />
      <use href="#miniBlock" transform="translate(92 119) scale(.56)" opacity=".8" />
      <use href="#miniBlock" transform="translate(302 20) scale(.58)" opacity=".82" />
      <g stroke="#14bca2" strokeWidth="1.6" opacity=".74">
        <path d="M159 49h9m-4.5-4.5v9M294 61h10m-5-5v10M322 144h7m-3.5-3.5v7" />
      </g>
    </svg>
  );
}
