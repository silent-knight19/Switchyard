import React from 'react';
import { PageHeading } from './WorkspaceUi';

const steps = [
  {
    title: 'Set the workspace budget',
    note: 'Set a monthly USD limit for all requests routed through this workspace.',
    href: '#org-settings',
    label: 'Open settings',
    admin: true,
  },
  {
    title: 'Connect a provider',
    note: 'Add your provider API key to the encrypted workspace vault.',
    href: '#provider-keys',
    label: 'Open provider keys',
    admin: true,
  },
  {
    title: 'Send a test request',
    note: 'Choose a model in Playground, send a prompt, and inspect the stream and timing.',
    href: '#playground',
    label: 'Open Playground',
  },
  {
    title: 'Inspect the attempt',
    note: 'Find the request in traces to see which model ran, how long it took, and what it cost.',
    href: '#traces',
    label: 'Open traces',
  },
  {
    title: 'Connect your application',
    note: 'Issue a virtual key, grant it access to the model you tested, and keep the key on your application server.',
    href: '#virtual-keys',
    label: 'Open virtual keys',
    admin: true,
  },
];

export function WorkspaceSetup({ admin }: { admin: boolean }) {
  return (
    <section>
      <PageHeading
        title="Getting started"
        description="Follow a request from workspace setup to your first integration."
      />
      {!admin && (
        <p className="alert alert-warning">
          Ask a workspace administrator to configure provider access and a budget first.
        </p>
      )}
      <ol className="setup-list">
        {steps
          .filter((step) => admin || !step.admin)
          .map((step) => (
            <li key={step.href}>
              <div>
                <h2>{step.title}</h2>
                <p>{step.note}</p>
              </div>
              <a className="btn btn-secondary" href={step.href}>
                {step.label}
                <span aria-hidden="true">↗</span>
              </a>
            </li>
          ))}
      </ol>
    </section>
  );
}
