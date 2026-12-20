import React from 'react';

/** The page's own width and spacing, so it renders the same wherever it is served from. */
export function Frame({ children }: { children: React.ReactNode }) {
    return <div className="ir-frame">{children}</div>;
}
