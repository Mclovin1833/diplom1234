import type { ReactNode } from 'react';

import { Icon } from './Icon';

type NoticeTone = 'info' | 'warning' | 'success' | 'danger';

type NoticeProps = {
  children: ReactNode;
  title: string;
  tone?: NoticeTone;
};

const noticeIcons = {
  info: 'info',
  warning: 'warning',
  success: 'checkCircle',
  danger: 'alert',
} as const;

export function Notice({ children, title, tone = 'info' }: NoticeProps) {
  return (
    <div className={`notice notice--${tone}`} role="note">
      <span className="notice-icon" aria-hidden="true">
        <Icon name={noticeIcons[tone]} size={17} />
      </span>
      <div className="notice-text">
        <p className="notice-title">{title}</p>
        <div className="notice-content">{children}</div>
      </div>
    </div>
  );
}
