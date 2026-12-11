'use client';

import React, { useEffect, useRef } from 'react';

export function PageHeading({
  title,
  description,
  children,
}: {
  title: string;
  description: string;
  children?: React.ReactNode;
}) {
  return (
    <header className="page-header">
      <div>
        <h1 className="page-title">{title}</h1>
        <p className="page-subtitle">{description}</p>
      </div>
      {children}
    </header>
  );
}

export function Drawer({
  title,
  onClose,
  busy = false,
  children,
}: {
  title: string;
  onClose: () => void;
  busy?: boolean;
  children: React.ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      className="inspector"
      aria-label={title}
      onClose={onClose}
      onCancel={(event) => {
        if (busy) event.preventDefault();
      }}
      onClick={(event) => {
        if (!busy && event.target === event.currentTarget) ref.current?.close();
      }}
    >
      <div className="inspector-body">
        <header className="drawer-head">
          <h2>{title}</h2>
          <button
            type="button"
            className="btn btn-ghost"
            disabled={busy}
            onClick={() => ref.current?.close()}
          >
            Close
          </button>
        </header>
        {children}
      </div>
    </dialog>
  );
}

export function Status({ value }: { value: string }) {
  const tone = ['active', 'completed', 'configured', 'available', 'complete'].includes(value)
    ? 'good'
    : ['failed', 'error', 'revoked', 'disabled', 'cancelled'].includes(value)
      ? 'bad'
      : 'neutral';
  return <span className={`status status-${tone}`}>{value.replaceAll('_', ' ')}</span>;
}
