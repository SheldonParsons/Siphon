export function AppIcon({ className = "size-16" }: { className?: string }) {
  return (
    <svg viewBox="100 100 824 824" className={className} aria-hidden="true">
      <defs>
        <linearGradient id="sp-ag" x1="0" y1="100" x2="0" y2="924" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#2D3038" />
          <stop offset="1" stopColor="#131519" />
        </linearGradient>
      </defs>
      <rect x="100" y="100" width="824" height="824" rx="186" fill="url(#sp-ag)" />
      <path
        d="M672 278H448A138 138 0 0 0 448 554H576A54 54 0 0 1 576 662H352A42 42 0 0 0 352 746H576A138 138 0 0 0 576 470H448A54 54 0 0 1 448 362H672A42 42 0 0 0 672 278Z"
        fill="none"
        stroke="#F2F3F5"
        strokeWidth="36"
      />
      <path
        d="M672 608A96 96 0 0 1 576 704H352"
        fill="none"
        stroke="#F2F3F5"
        strokeWidth="28"
        strokeLinecap="round"
      />
    </svg>
  );
}

/** Brand Lockup (icon + geometric wordmark), height 24px in window top-left */
export function SiphonLockup({ className = "h-6 w-auto text-ink" }: { className?: string }) {
  return (
    <svg viewBox="0 0 152 40" className={className} aria-label="Siphon">
      <defs>
        <linearGradient id="sp-lk" x1="0" y1="0" x2="0" y2="40" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#3A3D44" />
          <stop offset="1" stopColor="#1A1C20" />
        </linearGradient>
      </defs>
      <rect width="40" height="40" rx="9.5" fill="url(#sp-lk)" />
      <rect
        x=".35"
        y=".35"
        width="39.3"
        height="39.3"
        rx="9.15"
        fill="none"
        stroke="#FFFFFF"
        strokeOpacity=".14"
        strokeWidth=".7"
      />
      <path
        d="M27.6 10.85H16.95a4.575 4.575 0 0 0 0 9.15h6.1a4.575 4.575 0 0 1 0 9.15H12.4"
        fill="none"
        stroke="#F2F3F5"
        strokeWidth="6.1"
        strokeLinecap="round"
      />
      <g
        transform="translate(49.4 4.16) scale(.66)"
        fill="none"
        stroke="currentColor"
        strokeWidth="5"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <path d="M26.5 10.5H11.75a6.75 6.75 0 0 0 0 13.5h8a6.75 6.75 0 0 1 0 13.5H5M37.5 20.5v17M48.5 20.5V46M76.5 10.5v27M76.5 29a8.5 8.5 0 0 1 17 0v8.5M132.5 20.5v17M132.5 29a8.5 8.5 0 0 1 17 0v8.5" />
        <circle cx="57" cy="29" r="8.5" />
        <circle cx="113" cy="29" r="8.5" />
        <circle cx="37.5" cy="12.5" r="3.1" stroke="none" fill="currentColor" />
      </g>
    </svg>
  );
}

export function PipeGlyph({
  className = "size-4",
  state = "on",
}: {
  className?: string;
  state?: "on" | "off" | "pend";
}) {
  return (
    <svg viewBox="0 0 22 22" className={`${className} shrink-0`} fill="none" stroke="currentColor" aria-hidden="true">
      <path
        d="M16 3.5H9A4.5 4.5 0 0 0 9 12.5H13A1.5 1.5 0 0 1 13 15.5H6A1.5 1.5 0 0 0 6 18.5H13A4.5 4.5 0 0 0 13 9.5H9A1.5 1.5 0 0 1 9 6.5H16A1.5 1.5 0 0 0 16 3.5Z"
        strokeWidth="1.4"
      />
      {state !== "off" && (
        <path
          d="M16 14A3 3 0 0 1 13 17H6"
          strokeWidth="1.6"
          strokeLinecap="round"
          strokeDasharray={state === "pend" ? "0 2.4" : undefined}
        />
      )}
    </svg>
  );
}

/** Unified graphite monogram tile (34px in list, 56px in detail) */
export function ItemTile({
  title,
  size = 34,
  radius = 10,
}: {
  title: string;
  size?: number;
  radius?: number;
}) {
  const ch = (title.trim()[0] || "?").toUpperCase();
  return (
    <span
      className="shrink-0 grid place-items-center font-semibold select-none"
      style={{
        width: `${size}px`,
        height: `${size}px`,
        borderRadius: `${radius}px`,
        background: "var(--c-tile)",
        color: "var(--c-tile-ink)",
        boxShadow: "inset 0 1px 0 rgba(255,255,255,0.12), 0 0 0 0.5px rgba(0,0,0,0.35)",
        fontSize: `${Math.round(size * 0.42)}px`,
      }}
    >
      {ch}
    </span>
  );
}

/** AI reference chip `{{ref}}` */
export function RefChip({
  name,
  copied,
  onClick,
  title,
}: {
  name: string;
  copied?: boolean;
  onClick?: () => void;
  title?: string;
}) {
  const inner = copied ? (
    <span className="ref-chip">✓ 已复制</span>
  ) : (
    <span className="ref-chip">{`{{${name}}}`}</span>
  );
  if (!onClick) return inner;
  return (
    <button type="button" onClick={onClick} title={title} className="focus-glow rounded-lg">
      {inner}
    </button>
  );
}
