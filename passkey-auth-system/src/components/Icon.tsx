import type { ReactNode, SVGProps } from 'react';

const icons = {
  overview: (
    <>
      <path d="M3 12h4l2.4-6.5 4.8 13L16.6 12H21" />
    </>
  ),
  dashboard: (
    <>
      <path d="M4 13h4.5l2-5.5 3.5 9 2-3.5H20" />
    </>
  ),
  sessions: (
    <>
      <rect x="4" y="5" width="16" height="11" rx="2" />
      <path d="M2.5 19h19" />
    </>
  ),
  passkeys: (
    <>
      <circle cx="8" cy="8" r="4" />
      <path d="M10.9 11.1 20 20.2" />
      <path d="M17.4 17.6l1.8-1.8" />
      <path d="M14.8 15l1.8-1.8" />
    </>
  ),
  events: (
    <>
      <path d="M12 3.2 19 6v5.2c0 4.4-2.9 7.9-7 9.8-4.1-1.9-7-5.4-7-9.8V6z" />
      <path d="M12 8.2v4.2" />
      <path d="M12 15.4h.01" />
    </>
  ),
  research: (
    <>
      <path d="M9 3h6" />
      <path d="M10 3v6.2L5.2 18a2 2 0 0 0 1.7 3h10.2a2 2 0 0 0 1.7-3L14 9.2V3" />
      <path d="M7.4 14h9.2" />
    </>
  ),
  login: (
    <>
      <path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4" />
      <path d="M14 8l4 4-4 4" />
      <path d="M9 12h9" />
    </>
  ),
  register: (
    <>
      <circle cx="9" cy="8" r="3.4" />
      <path d="M3 20c0-3.2 2.7-5.6 6-5.6s6 2.4 6 5.6" />
      <path d="M18 8v6" />
      <path d="M15 11h6" />
    </>
  ),
  userPlus: (
    <>
      <circle cx="9" cy="8" r="3.4" />
      <path d="M3 20c0-3.2 2.7-5.6 6-5.6s6 2.4 6 5.6" />
      <path d="M18 8v6" />
      <path d="M15 11h6" />
    </>
  ),
  logout: (
    <>
      <path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4" />
      <path d="M10 8l-4 4 4 4" />
      <path d="M6 12h9" />
    </>
  ),
  settings: (
    <>
      <path d="M4 7h8" />
      <path d="M16 7h4" />
      <circle cx="14" cy="7" r="2" />
      <path d="M4 17h3" />
      <path d="M11 17h9" />
      <circle cx="9" cy="17" r="2" />
    </>
  ),
  password: (
    <>
      <rect x="4" y="10" width="16" height="10.5" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
      <path d="M12 14v2.6" />
    </>
  ),
  totp: (
    <>
      <path d="M12 3.2 19 6v5.2c0 4.4-2.9 7.9-7 9.8-4.1-1.9-7-5.4-7-9.8V6z" />
      <path d="M9 12.2l2.1 2.1 4-4.3" />
    </>
  ),
  passkey: (
    <>
      <path d="M12 4.4a7.6 7.6 0 0 1 7.6 7.6" />
      <path d="M4.4 12A7.6 7.6 0 0 1 12 4.4" />
      <path d="M8.2 12a3.8 3.8 0 0 1 7.6 0v1.4" />
      <path d="M6.4 15.9c.7-1.1 1-2.4 1-3.9a4.6 4.6 0 0 1 9.2 0c0 2.1-.4 3.7-1.1 5.2" />
      <path d="M9.2 18.2c.6-1.3.9-2.6.9-3.8" />
      <path d="M12 20.4c1-1.7 1.5-3.5 1.5-5.1v-3a1.5 1.5 0 0 0-3 0v2.9" />
    </>
  ),
  device: (
    <>
      <rect x="3" y="5" width="12.5" height="9" rx="1.8" />
      <path d="M7 18h5" />
      <rect x="16.5" y="9.5" width="4.5" height="10" rx="1.2" />
      <path d="M18.6 17.2h.3" />
    </>
  ),
  user: (
    <>
      <circle cx="12" cy="8" r="3.6" />
      <path d="M5 20c0-3.4 3-6 7-6s7 2.6 7 6" />
    </>
  ),
  users: (
    <>
      <circle cx="9" cy="8.5" r="3.2" />
      <path d="M3 19.5c0-3 2.5-5.3 6-5.3s6 2.3 6 5.3" />
      <path d="M16 5.5a3 3 0 0 1 0 5.8" />
      <path d="M17.4 14.5c2.2.5 3.6 2.1 3.6 4.3" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 7.5V12l3 2" />
    </>
  ),
  arrowRight: (
    <>
      <path d="M4 12h15" />
      <path d="M13 6l6 6-6 6" />
    </>
  ),
  arrowUpRight: (
    <>
      <path d="M7 17 17 7" />
      <path d="M9 7h8v8" />
    </>
  ),
  check: (
    <>
      <path d="M5 12.5l4.2 4.2L19 7" />
    </>
  ),
  checkCircle: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M8.3 12.2l2.5 2.5 4.9-5.2" />
    </>
  ),
  warning: (
    <>
      <path d="M12 4.2 20.8 19.4H3.2z" />
      <path d="M12 9.5v4.3" />
      <path d="M12 16.8h.01" />
    </>
  ),
  alert: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 7.6v5.2" />
      <path d="M12 16.2h.01" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M12 11v5.2" />
      <path d="M12 7.8h.01" />
    </>
  ),
  refresh: (
    <>
      <path d="M19.6 11a7.8 7.8 0 0 0-13.8-4L4 9" />
      <path d="M4 4.2V9h4.6" />
      <path d="M4.4 13a7.8 7.8 0 0 0 13.8 4l1.8-2" />
      <path d="M20 19.8V15h-4.6" />
    </>
  ),
  mail: (
    <>
      <rect x="3" y="5" width="18" height="14" rx="2" />
      <path d="M4 7.2l8 6 8-6" />
    </>
  ),
  external: (
    <>
      <path d="M14 4h6v6" />
      <path d="M20 4l-9 9" />
      <path d="M18 14v4.5a1.5 1.5 0 0 1-1.5 1.5H5.5A1.5 1.5 0 0 1 4 18.5V7.5A1.5 1.5 0 0 1 5.5 6H10" />
    </>
  ),
  chevronDown: (
    <>
      <path d="M6 9.5l6 6 6-6" />
    </>
  ),
  chevronLeft: (
    <>
      <path d="M14.5 6l-6 6 6 6" />
    </>
  ),
  chevronRight: (
    <>
      <path d="M9.5 6l6 6-6 6" />
    </>
  ),
  laptop: (
    <>
      <rect x="4" y="5" width="16" height="11" rx="2" />
      <path d="M2.5 19h19" />
    </>
  ),
  smartphone: (
    <>
      <rect x="7" y="3" width="10" height="18" rx="2.2" />
      <path d="M11.4 17.6h1.2" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3.2 19 6v5.2c0 4.4-2.9 7.9-7 9.8-4.1-1.9-7-5.4-7-9.8V6z" />
    </>
  ),
  shieldOff: (
    <>
      <path d="M12 3.2 19 6v5.2c0 4.4-2.9 7.9-7 9.8-4.1-1.9-7-5.4-7-9.8V6z" />
      <path d="M5.2 5.1 19 18.9" />
    </>
  ),
  scanFace: (
    <>
      <path d="M4 8.5V6.2A2.2 2.2 0 0 1 6.2 4h2.3" />
      <path d="M15.5 4h2.3A2.2 2.2 0 0 1 20 6.2v2.3" />
      <path d="M20 15.5v2.3a2.2 2.2 0 0 1-2.2 2.2h-2.3" />
      <path d="M8.5 20H6.2A2.2 2.2 0 0 1 4 17.8v-2.3" />
      <path d="M9 9.4v1.4" />
      <path d="M15 9.4v1.4" />
      <path d="M9 14.6c1.8 1.6 4.2 1.6 6 0" />
    </>
  ),
  key: (
    <>
      <circle cx="8" cy="8" r="4" />
      <path d="M10.9 11.1 20 20.2" />
      <path d="M17.4 17.6l1.8-1.8" />
    </>
  ),
  lock: (
    <>
      <rect x="4" y="10" width="16" height="10.5" rx="2" />
      <path d="M8 10V7a4 4 0 0 1 8 0v3" />
    </>
  ),
  gauge: (
    <>
      <path d="M4 16.5a8 8 0 1 1 16 0" />
      <path d="M12 16.5l4.2-5.3" />
      <path d="M12 17.9h.01" />
    </>
  ),
  x: (
    <>
      <path d="M6 6l12 12" />
      <path d="M18 6 6 18" />
    </>
  ),
  copy: (
    <>
      <rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2" />
      <path d="M15.5 8.5v-3a1.5 1.5 0 0 0-1.5-1.5H5.5A1.5 1.5 0 0 0 4 5.5V14a1.5 1.5 0 0 0 1.5 1.5h3" />
    </>
  ),
  download: (
    <>
      <path d="M12 4v11" />
      <path d="M7.2 10.4 12 15.2l4.8-4.8" />
      <path d="M4 20h16" />
    </>
  ),
  trash: (
    <>
      <path d="M4 7h16" />
      <path d="M9.5 7V4h5v3" />
      <path d="M6.2 7l.9 13h9.8l.9-13" />
      <path d="M10 11v5.5" />
      <path d="M14 11v5.5" />
    </>
  ),
  pencil: (
    <>
      <path d="M4 20l1-4.2L16.4 4.4a1.8 1.8 0 0 1 2.5 0l.7.7a1.8 1.8 0 0 1 0 2.5L8.2 19 4 20z" />
      <path d="M14.5 6.3l3.2 3.2" />
    </>
  ),
  file: (
    <>
      <path d="M6 3.5h7l5 5V20.5H6z" />
      <path d="M13 3.5v5h5" />
    </>
  ),
  loader: (
    <>
      <circle cx="12" cy="12" r="8" opacity="0.25" />
      <path d="M12 4a8 8 0 0 1 8 8" />
    </>
  ),
  filter: (
    <>
      <path d="M4 7h16" />
      <path d="M7 12h10" />
      <path d="M10 17h4" />
    </>
  ),
  plus: (
    <>
      <path d="M12 5v14" />
      <path d="M5 12h14" />
    </>
  ),
  menu: (
    <>
      <path d="M4 7h16" />
      <path d="M4 12h16" />
      <path d="M4 17h16" />
    </>
  ),
  dots: (
    <>
      <path d="M6 12h.01" />
      <path d="M12 12h.01" />
      <path d="M18 12h.01" />
    </>
  ),
  userCheck: (
    <>
      <circle cx="9" cy="8" r="3.4" />
      <path d="M3 20c0-3.2 2.7-5.6 6-5.6 1.2 0 2.3.3 3.2.9" />
      <path d="M16 17.2l2 2 4-4.2" />
    </>
  ),
  sun: (
    <>
      <circle cx="12" cy="12" r="3.6" />
      <path d="M12 3v2.2" />
      <path d="M12 18.8V21" />
      <path d="M3 12h2.2" />
      <path d="M18.8 12H21" />
      <path d="M5.6 5.6l1.6 1.6" />
      <path d="M16.8 16.8l1.6 1.6" />
      <path d="M18.4 5.6l-1.6 1.6" />
      <path d="M7.2 16.8l-1.6 1.6" />
    </>
  ),
  moon: (
    <>
      <path d="M20 14.4A8.2 8.2 0 0 1 9.6 4a8.2 8.2 0 1 0 10.4 10.4z" />
    </>
  ),
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof icons;

type IconProps = Omit<SVGProps<SVGSVGElement>, 'name' | 'children' | 'strokeWidth'> & {
  name: IconName;
  size?: number;
  strokeWidth?: number;
};

export function Icon({ name, size = 18, strokeWidth = 1.75, ...props }: IconProps) {
  return (
    <svg
      {...props}
      aria-hidden="true"
      focusable="false"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {icons[name]}
    </svg>
  );
}
