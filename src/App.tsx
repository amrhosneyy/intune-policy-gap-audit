import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Frame } from './frame';
import { fileText, parseExport, parseMany, FileResult, Parsed } from './engine';
import { evaluate, findGaps, gapBlockers, Finding, Gap, GapBlocker, PolicyView, Severity } from './rules';
import { SAMPLE } from './sample';
import { CONCEPTS, conceptById, conceptFor, friendlyValue, normalize, Concept } from './catalog';
import { BASELINE, BASELINE_ROWS, BaselineRow } from './baseline';

const SEVERITY_LABEL: Record<Severity, string> = {
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    info: 'Note',
};

const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'info'];

const READ_ON = '19 December 2026';

/**
 * How many rows a list renders before it asks. Rendering every policy three times
 * (findings, policy list, documentation) is what makes a few thousand policies slow,
 * so each list shows this many and offers the rest behind a button.
 */
const LIST_PAGE = 200;

/** why the checks below did not run, in this export's own terms */
const blockerSentence = (blockers: GapBlocker[]): string => {
    const kinds = new Set(blockers.map((b) => b.kind));
    const reasons: string[] = [];
    if (kinds.has('endpoint-security')) reasons.push('endpoint security policies are listed but not read');
    if (kinds.has('unreadable-policy')) reasons.push('a policy arrived without the settings it declares');
    if (kinds.has('failed-file')) reasons.push('a file could not be read');
    if (kinds.has('paged')) reasons.push('the file is one page of a paged response');
    const list = reasons.length > 1 ? `${reasons.slice(0, -1).join(', ')} and ${reasons[reasons.length - 1]}` : reasons[0] ?? '';
    if (!list) return '';
    return `${list.charAt(0).toUpperCase()}${list.slice(1)}, so these checks could not run. They are not findings: this tool is not saying the protection is missing, only that this export cannot show it.`;
};

const cannotCheck = (identities: number): string[] => [
    'Conditional Access rules, MFA and sign-in policy. They live in Entra, not in a policy export.',
    'Which groups a policy actually reaches. The export shows assignment targets, not their members or exclusions.',
    'The real state of a device. These are the rules you set, not what any laptop or phone reports.',
    'App protection (MAM) policies, app configuration policies and Autopilot profiles. They are separate exports.',
    'Tenant-wide switches such as the Defender for Endpoint connection, enrolment restrictions and role assignments.',
    `Settings Catalog settings this tool has no identity for. It maps ${identities} setting identities across Defender, BitLocker, firewall, SmartScreen, local security, printers, SMB, RDP, user rights and the rest of the Administrative Templates set; a setting outside that map is listed and searchable by its raw ID, but the baseline cannot judge it.`,
    'Defender antivirus properties and the BitLocker system-drive startup setting are beta-only in Microsoft Graph. A v1.0 export of a configuration policy does not carry them, so those rules are judged through Settings Catalog definition IDs instead, and a v1.0 configuration policy is not judged on them. The Defender settings this covers are real-time, cloud and behaviour monitoring, archive, script and download scanning, the network protection type, and the ASR per-rule properties. Six of them are published in two spellings: the beta resource carries defenderAllowX and defenderDisableX side by side, and the Settings Catalog also carries the Administrative Templates policies that turn the same protection off, so this tool reads both and treats Disable = true as the protection being off. The SmartScreen properties are in v1.0.',
    'macOS and Linux policies, and custom OMA-URI payloads, where the meaning is in the value you wrote.',
    'Whether a policy is in conflict with another one. Intune reports that per device, not in the export.',
];

/**
 * Stored values and the baseline's own wording are not always the same word: a
 * firewall profile is "allowed" in Graph and "True" in the baseline, and a default
 * inbound action is 1 for Block. Compare the canonical form as well as the raw text.
 */
const SYNONYMS: Record<string, string> = {
    allowed: 'true',
    enabled: 'true',
    enable: 'true',
    on: 'true',
    yes: 'true',
    block: 'true',
    '1': 'true',
    blocked: 'false',
    disabled: 'false',
    disable: 'false',
    off: 'false',
    no: 'false',
    'not allowed': 'false',
    none: 'false',
    '0': 'false',
};

const canonical = (value: string) => {
    const v = value.trim().toLowerCase();
    return SYNONYMS[v] ?? v;
};

/** does one stored value satisfy the baseline row? */
const satisfiesBaseline = (row: BaselineRow, value: string) => {
    if (row.match) return row.match.includes(value.trim().toLowerCase()) || row.match.includes(canonical(value));
    return canonical(value) === 'true';
};

type SettingEntry = {
    policy: string;
    platform: string;
    kind: string;
    /** the value exactly as the policy stores it */
    value: string;
    identity: string;
    /** the value translated into the baseline's wording, where a row needs that */
    compared?: string;
};

type SettingRow = {
    id: string;
    label: string;
    family: string;
    doc?: { title: string; url: string };
    mapped: boolean;
    entries: SettingEntry[];
    conflict: boolean;
};

type BaselineResult = { row: BaselineRow; status: 'ok' | 'different' | 'missing'; entries: SettingEntry[] };

function severityRank(s: Severity) {
    return SEVERITY_ORDER.indexOf(s);
}

const kindLabel = (kind: string) =>
    kind === 'compliance'
        ? 'Compliance'
        : kind === 'settingsCatalog'
          ? 'Settings catalog'
          : kind === 'intent'
            ? 'Endpoint security'
            : 'Configuration';

/**
 * An endpoint security policy carries no platform field. When it cannot be told
 * apart, the page says what it is rather than calling it "Other".
 */
const platformLabel = (p: PolicyView) => (p.kind === 'intent' && p.platform === 'Other' ? 'Platform not read' : p.platform);

/**
 * A Settings Catalog policy's settings are the Settings Catalog items, not the
 * policy's own properties (description, dates, template reference). For a
 * configuration or compliance policy the properties are the settings. An endpoint
 * security policy is not read, so none of its fields are settings either.
 */
const entriesOf = (p: PolicyView) =>
    p.kind === 'settingsCatalog'
        ? p.entries.filter((e) => e.kind === 'catalog')
        : p.kind === 'intent'
          ? []
          : p.entries;

function useReport(parsed: Parsed | null) {
    return useMemo(() => {
        if (!parsed) return null;
        const rows = parsed.policies.map((p: PolicyView) => ({ policy: p, findings: evaluate(p) }));
        const findings: Finding[] = rows.flatMap((r) => r.findings);
        const gaps: Gap[] = findGaps(parsed.policies, {
            paged: parsed.paged,
            failedFiles: parsed.files.filter((f) => f.error).map((f) => f.name),
            findings,
        });
        const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, info: 0 };
        for (const f of findings) counts[f.severity] += 1;
        for (const g of gaps) counts[g.severity] += 1;

        // setting index: concept rows where the identity is known, raw rows where it is not
        const index = new Map<string, SettingRow>();
        for (const policy of parsed.policies) {
            for (const entry of entriesOf(policy)) {
                const concept: Concept | undefined = conceptFor(entry.kind, entry.key);
                const key = concept ? `concept:${concept.id}` : `raw:${entry.kind}:${entry.key}`;
                let row = index.get(key);
                if (!row) {
                    row = {
                        id: key,
                        label: concept ? concept.label : entry.key,
                        family: concept ? concept.family : entry.kind === 'catalog' ? 'Settings Catalog setting' : 'Policy property',
                        doc: concept?.doc,
                        mapped: Boolean(concept),
                        entries: [],
                        conflict: false,
                    };
                    index.set(key, row);
                }
                row.entries.push({
                    policy: policy.name,
                    platform: policy.platform,
                    kind: policy.kind,
                    value: entry.value,
                    identity: entry.key,
                });
            }
        }
        const settings = [...index.values()];
        for (const row of settings) {
            const states = new Set(row.entries.map((e) => normalize(e.value).state + '|' + normalize(e.value).text));
            row.conflict = row.entries.length > 1 && states.size > 1;
        }

        // baseline comparison
        const baseline: BaselineResult[] = BASELINE_ROWS.map((row) => {
            const concept = conceptById(row.conceptId);
            const entries: SettingEntry[] = [];
            if (concept) {
                for (const policy of parsed.policies) {
                    for (const entry of entriesOf(policy)) {
                        if (concept.identities.some((i) => i.kind === entry.kind && i.key === entry.key)) {
                            entries.push({
                                policy: policy.name,
                                platform: policy.platform,
                                kind: policy.kind,
                                value: entry.value,
                                identity: entry.key,
                                compared: row.map?.[entry.key]?.[entry.value.trim().toLowerCase()],
                            });
                        }
                    }
                }
            }
            if (!entries.length) return { row, status: 'missing' as const, entries };
            if (row.numeric !== undefined) {
                const numbers = entries.map((e) => Number(e.value));
                const ok = numbers.every((n) => Number.isFinite(n) && n === row.numeric);
                return { row, status: ok ? ('ok' as const) : ('different' as const), entries };
            }
            // every policy that sets this setting has to agree with the baseline;
            // one policy turning it off is a finding even if another turns it on
            const ok = entries.every((e) => satisfiesBaseline(row, e.compared ?? e.value));
            return { row, status: ok ? ('ok' as const) : ('different' as const), entries };
        });

        const settingsRead = parsed.policies.reduce((n, p) => n + entriesOf(p).length, 0);

        // One problem is one rule that tripped, however many policies it tripped on,
        // plus one protection missing from the export. That way the headline measures
        // the estate, not how many policies the file happens to contain.
        const issueSeverity = new Map<string, Severity>();
        for (const f of findings) if (!issueSeverity.has(f.ruleId)) issueSeverity.set(f.ruleId, f.severity);
        for (const g of gaps) issueSeverity.set(g.id, g.severity);
        const issueCounts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, info: 0 };
        for (const severity of issueSeverity.values()) issueCounts[severity] += 1;

        // a check that could not run is not a finding: it is listed on its own
        const skippedGaps = gaps.filter((g) => g.id.startsWith('gap-skipped-'));
        const missingGaps = gaps.filter((g) => !g.id.startsWith('gap-skipped-'));

        return {
            rows,
            findings,
            gaps,
            missingGaps,
            skippedGaps,
            blockers: gapBlockers(parsed.policies, {
                paged: parsed.paged,
                failedFiles: parsed.files.filter((f) => f.error).map((f) => f.name),
            }),
            counts,
            issueCounts,
            issueTotal: issueCounts.critical + issueCounts.high + issueCounts.medium,
            files: parsed.files,
            paged: parsed.paged,
            settingsRead,
            settings,
            baseline,
        };
    }, [parsed]);
}

/** Severity is never colour alone: the chip carries the word as text. */
function SeverityDot({ severity }: { severity: Severity }) {
    return <span className={`ir-sev ir-sev-${severity}`}>{SEVERITY_LABEL[severity]}</span>;
}

function GapItem({ gap }: { gap: Gap }) {
    return (
        <li className="ir-gap">
            <div className="ir-finding-head">
                <SeverityDot severity={gap.severity} />
                <span className="ir-finding-title">{gap.title}</span>
                {gap.recommendation && <span className="ir-tag">recommendation</span>}
            </div>
            <p className="ir-why">{gap.why}</p>
            <DocLink title={gap.doc.title} url={gap.doc.url} />
        </li>
    );
}

function DocLink({ title, url }: { title: string; url: string }) {
    return (
        <a className="ir-doc" href={url} target="_blank" rel="noreferrer noopener">
            {title}
            <span aria-hidden="true"> ↗</span>
        </a>
    );
}

export function App() {
    const [parsed, setParsed] = useState<Parsed | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [busy, setBusy] = useState(false);
    const [dragging, setDragging] = useState(false);
    const [filter, setFilter] = useState<Severity | 'all'>('all');
    const [pasteOpen, setPasteOpen] = useState(false);
    const [pasteValue, setPasteValue] = useState('');
    const [query, setQuery] = useState('');
    const [docsOpen, setDocsOpen] = useState(false);
    // the baseline list is 300+ rows: on a phone it would bury everything below it
    const [allFindings, setAllFindings] = useState(false);
    const [allPolicies, setAllPolicies] = useState(false);
    const [allDocs, setAllDocs] = useState(false);
    const [baselineOpen, setBaselineOpen] = useState(
        () => typeof window === 'undefined' || !window.matchMedia('(max-width: 899px)').matches,
    );
    const fileInput = useRef<HTMLInputElement | null>(null);
    const report = useReport(parsed);

    // the documentation panel is a dialog: the page behind it does not scroll
    useEffect(() => {
        if (!docsOpen) return;
        document.body.classList.add('ir-locked');
        return () => document.body.classList.remove('ir-locked');
    }, [docsOpen]);

    const readFiles = useCallback(async (files: File[]) => {
        if (!files.length) return;
        setBusy(true);
        setError(null);
        setAllFindings(false);
        setAllPolicies(false);
        setAllDocs(false);
        const texts: string[] = [];
        const names: string[] = [];
        const unreadable: FileResult[] = [];
        const seenUnreadable = new Set<string>();
        for (const file of files) {
            try {
                texts.push(await fileText(file));
                names.push(file.name);
            } catch {
                if (seenUnreadable.has(file.name)) continue;
                seenUnreadable.add(file.name);
                unreadable.push({ name: file.name, policies: 0, paged: false, tooDeep: 0, error: 'could not be read' });
            }
        }
        try {
            const parsedFiles = parseMany(texts, names);
            const result: Parsed = { ...parsedFiles, files: [...parsedFiles.files, ...unreadable] };
            if (result.policies.length) {
                setParsed(result);
            } else {
                const failures = result.files.filter((f) => f.error).map((f) => `${f.name}: ${f.error}`);
                setError(failures.length ? `Nothing could be read. ${failures.join(' · ')}` : 'No policies found in those files.');
                setParsed(null);
            }
        } catch (err) {
            // a file that breaks the reader must not leave the page stuck on "Reading…"
            console.error(err);
            setParsed(null);
            setError('That file could not be read.');
        } finally {
            setBusy(false);
        }
    }, []);

    const onDrop = useCallback(
        (event: React.DragEvent<HTMLDivElement>) => {
            event.preventDefault();
            setDragging(false);
            void readFiles(Array.from(event.dataTransfer.files ?? []));
        },
        [readFiles],
    );

    const reset = () => {
        setParsed(null);
        setError(null);
        setFilter('all');
        setAllFindings(false);
        setAllPolicies(false);
        setAllDocs(false);
        setPasteOpen(false);
        setPasteValue('');
        setQuery('');
        setDocsOpen(false);
    };

    const visible = report
        ? [...report.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity)).filter((f) => filter === 'all' || f.severity === filter)
        : [];

    const matches = useMemo(() => {
        if (!report || !query.trim()) return [];
        const q = query.trim().toLowerCase();
        return report.settings
            .filter((row) => row.label.toLowerCase().includes(q) || row.family.toLowerCase().includes(q) || row.entries.some((e) => e.identity.toLowerCase().includes(q)))
            .sort((a, b) => {
                const aExact = a.label.toLowerCase().startsWith(q) ? 0 : 1;
                const bExact = b.label.toLowerCase().startsWith(q) ? 0 : 1;
                return aExact - bExact || b.entries.length - a.entries.length;
            })
            .slice(0, 8);
    }, [report, query]);

    const baselineScore = useMemo(() => {
        if (!report) return null;
        const ok = report.baseline.filter((b) => b.status === 'ok').length;
        const different = report.baseline.filter((b) => b.status === 'different').length;
        const missing = report.baseline.filter((b) => b.status === 'missing').length;
        // the score is about the settings this export actually sets, not about how much
        // of the baseline the file happens to leave out
        return { ok, different, missing, set: ok + different, compared: report.baseline.length };
    }, [report]);

    return (
        <Frame>
            <div className="ir">
                <header className="ir-hero">
                    <div className="ir-hero-text">
                        <p className="ir-eyebrow">Free tool · runs in your browser</p>
                        <h1 className="ir-title">Check what your Intune policies leave open</h1>
                        <p className="ir-lede">
                            Drop in the JSON export of your configuration and compliance policies. You get a readable list of the risky
                            settings and the protections that are missing, each one linked to the Microsoft page that explains it.
                        </p>
                    </div>
                    {report && (
                        <div className="ir-hero-actions">
                            <button type="button" className="ir-btn" onClick={() => setDocsOpen(true)} aria-expanded={docsOpen}>
                                Documentation
                            </button>
                            <button type="button" className="ir-btn ir-btn-primary" onClick={reset}>
                                Check another export
                            </button>
                        </div>
                    )}
                </header>

                {!report && (
                    <div className="ir-start">
                        <div
                            className={`ir-drop ${dragging ? 'is-dragging' : ''}`}
                            onDragOver={(e) => {
                                e.preventDefault();
                                setDragging(true);
                            }}
                            onDragLeave={() => setDragging(false)}
                            onDrop={onDrop}
                        >
                            <div className="ir-drop-icon" aria-hidden="true">
                                <svg viewBox="0 0 48 48" width="34" height="34" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
                                    <path d="M24 31V13" />
                                    <path d="M17.5 19.5 24 13l6.5 6.5" />
                                    <path d="M10 30v3.5A3.5 3.5 0 0 0 13.5 37h21a3.5 3.5 0 0 0 3.5-3.5V30" />
                                </svg>
                            </div>
                            <p className="ir-drop-title">Add your JSON export</p>
                            <p className="ir-drop-hint">
                                Drag files here or choose them. One or several: Graph responses, portal exports and backup folders
                                all work.
                            </p>
                            <div className="ir-drop-actions">
                                <button type="button" className="ir-btn ir-btn-primary" onClick={() => fileInput.current?.click()} disabled={busy}>
                                    {busy ? 'Reading…' : 'Choose a file'}
                                </button>
                                <button type="button" className="ir-btn" onClick={() => setPasteOpen((v) => !v)}>
                                    Paste JSON instead
                                </button>
                            </div>
                            <input
                                ref={fileInput}
                                type="file"
                                accept=".json,application/json,text/plain"
                                multiple
                                className="ir-file"
                                onChange={(e) => {
                                    void readFiles(Array.from(e.target.files ?? []));
                                    e.target.value = '';
                                }}
                            />
                        </div>

                        {pasteOpen && (
                            <div className="ir-paste">
                                <label className="ir-label" htmlFor="ir-paste-box">
                                    Paste the JSON
                                </label>
                                <textarea
                                    id="ir-paste-box"
                                    className="ir-textarea"
                                    value={pasteValue}
                                    placeholder='{ "value": [ { "@odata.type": "#microsoft.graph.windows10CompliancePolicy", … } ] }'
                                    onChange={(e) => setPasteValue(e.target.value)}
                                    rows={6}
                                />
                                <button
                                    type="button"
                                    className="ir-btn ir-btn-primary"
                                    onClick={() => {
                                        try {
                                            const result = parseMany([pasteValue], ['Pasted JSON']);
                                            if (result.policies.length) {
                                                setParsed(result);
                                            } else setError(result.errors[0] ?? 'No policies found in that text.');
                                        } catch (err) {
                                            console.error(err);
                                            setParsed(null);
                                            setError('That file could not be read.');
                                        }
                                    }}
                                >
                                    Check this
                                </button>
                            </div>
                        )}

                        {error && (
                            <p className="ir-error" role="status">
                                {error}
                            </p>
                        )}

                        <div className="ir-sample">
                            <p>No export handy? See it work on a sample tenant first.</p>
                            <button
                                type="button"
                                className="ir-btn ir-btn-ghost"
                                onClick={() => {
                                    setParsed(parseExport(SAMPLE, 'Sample export'));
                                    setError(null);
                                }}
                            >
                                Open a sample export
                            </button>
                        </div>

                        <details className="ir-how">
                            <summary>Where the file comes from</summary>
                            <p>
                                Any JSON that contains the policies works: a Graph response, a single policy, or a folder of files from
                                a backup script. The three collections this reads are <code>deviceConfigurations</code>,{' '}
                                <code>deviceCompliancePolicies</code> and, for Settings Catalog, <code>configurationPolicies</code>.
                                Files can be UTF-8 or UTF-16, with or without a byte order mark, because PowerShell exports are often
                                UTF-16.
                            </p>
                        </details>

                        <ul className="ir-promises">
                            <li>No sign-in, no account, no server.</li>
                            <li>The file is read in this page and never uploaded.</li>
                            <li>Nothing is saved between visits.</li>
                        </ul>
                    </div>
                )}
                {report && (
                    <div className="ir-dash">
                        <section className="ir-tiles" aria-label="Totals for this export">
                            <div className="ir-tile ir-tile-lead">
                                <span className="ir-tile-label">
                                    {report.issueTotal === 1 ? 'Distinct problem' : 'Distinct problems'}
                                </span>
                                <span className="ir-tile-num">{report.issueTotal}</span>
                            </div>
                            {(['critical', 'high', 'medium'] as Severity[]).map((s) => (
                                <div key={s} className={`ir-tile ir-tile-${s === 'critical' ? 'crit' : s === 'high' ? 'high' : 'med'}`}>
                                    <span className="ir-tile-label">
                                        <span className={`ir-key ir-key-${s}`} aria-hidden="true" />
                                        {SEVERITY_LABEL[s]}
                                    </span>
                                    <span className="ir-tile-num">{report.issueCounts[s]}</span>
                                </div>
                            ))}
                            <div className="ir-tile">
                                <span className="ir-tile-label">Policies read</span>
                                <span className="ir-tile-num">{report.rows.length}</span>
                            </div>
                            <div className="ir-tile">
                                <span className="ir-tile-label">Settings seen</span>
                                <span className="ir-tile-num">{report.settingsRead}</span>
                            </div>
                        </section>

                        <p className="ir-meta">
                            {report.findings.length} {report.findings.length === 1 ? 'finding' : 'findings'} in {report.rows.length}{' '}
                            {report.rows.length === 1 ? 'policy' : 'policies'} · {report.missingGaps.length} missing from the export ·{' '}
                            {report.skippedGaps.length} {report.skippedGaps.length === 1 ? 'check' : 'checks'} not run
                        </p>

                        <div className={`ir-columns ${query.trim() ? 'is-searching' : ''}`}>
                            <aside className="ir-rail" aria-label="Files, search and filters">
                                <section className="ir-rail-block">
                                    <h2 className="ir-rail-title">Files</h2>
                                    <ul className="ir-files">
                                        {report.files.map((f, i) => (
                                            <li key={`${f.name}-${i}`} className={`ir-file-row ${f.error ? 'is-bad' : 'is-ok'}`}>
                                                <span className="ir-file-row-name">{f.name}</span>
                                                <span className="ir-file-row-state">
                                                    {f.error
                                                        ? `Not read: ${f.error}`
                                                        : `${f.policies} ${f.policies === 1 ? 'policy' : 'policies'}`}
                                                </span>
                                                {f.paged && (
                                                    <span className="ir-file-row-note">
                                                        One page of a paged response: drop every page, or the report is about part of the tenant.
                                                    </span>
                                                )}
                                                {f.tooDeep > 0 && (
                                                    <span className="ir-file-row-note">
                                                        {f.tooDeep} {f.tooDeep === 1 ? 'object sits' : 'objects sit'} deeper than this tool
                                                        walks, and {f.tooDeep === 1 ? 'was' : 'were'} not read.
                                                    </span>
                                                )}
                                            </li>
                                        ))}
                                    </ul>
                                </section>

                                <section className="ir-rail-block">
                                    <h2 className="ir-rail-title">Find a setting</h2>
                                    <p className="ir-rail-sub">
                                        Search every policy in the file at once: who sets this setting, to what, and whether they disagree.
                                    </p>
                                    <label className="ir-sr" htmlFor="ir-search">
                                        Search a setting
                                    </label>
                                    <input
                                        id="ir-search"
                                        type="search"
                                        className="ir-input"
                                        placeholder="real-time protection, password length…"
                                        value={query}
                                        onChange={(e) => setQuery(e.target.value)}
                                    />
                                    {!query.trim() && (
                                        <div className="ir-suggest">
                                            {['Real-time protection', 'BitLocker', 'Password length', 'Firewall', 'SmartScreen'].map((s) => (
                                                <button key={s} type="button" className="ir-chip" onClick={() => setQuery(s)}>
                                                    {s}
                                                </button>
                                            ))}
                                            <span className="ir-suggest-note">{report.settings.length} distinct settings across the file</span>
                                        </div>
                                    )}
                                    {query.trim() && (
                                        <button type="button" className="ir-btn ir-btn-ghost ir-clear" onClick={() => setQuery('')}>
                                            Clear the search
                                        </button>
                                    )}
                                </section>

                                <section className="ir-rail-block">
                                    <h2 className="ir-rail-title">Severity</h2>
                                    <div className="ir-filters" role="group" aria-label="Filter by severity">
                                        {(['all', 'critical', 'high', 'medium'] as const).map((f) => (
                                            <button
                                                key={f}
                                                type="button"
                                                className={`ir-chip ${filter === f ? 'is-on' : ''}`}
                                                aria-pressed={filter === f}
                                                onClick={() => setFilter(f)}
                                            >
                                                {f === 'all' ? 'All' : SEVERITY_LABEL[f]}
                                            </button>
                                        ))}
                                    </div>
                                </section>
                            </aside>

                            <div className="ir-main">
                                {query.trim() && (
                                    <section className="ir-section">
                                        <h2 className="ir-h2">Settings matching “{query.trim()}”</h2>
                                        {matches.length === 0 ? (
                                            <p className="ir-empty">
                                                No setting in this export matches “{query.trim()}”. Try a shorter word, or the raw setting name.
                                            </p>
                                        ) : (
                                            matches.map((row) => (
                                                <article key={row.id} className="ir-result">
                                                    <header className="ir-result-head">
                                                        <div>
                                                            <h3 className="ir-result-title">{row.label}</h3>
                                                            <p className="ir-result-meta">
                                                                {row.family}
                                                                {!row.mapped && ' · identity across policy types not confirmed'}
                                                            </p>
                                                        </div>
                                                        {row.conflict ? (
                                                            <span className="ir-badge ir-badge-conflict">Policies disagree</span>
                                                        ) : (
                                                            <span className="ir-badge">
                                                                {row.entries.length} {row.entries.length === 1 ? 'policy' : 'policies'}
                                                            </span>
                                                        )}
                                                    </header>
                                                    <ul className="ir-values">
                                                        {row.entries.map((e, i) => (
                                                            <li key={`${e.policy}-${e.identity}-${i}`} className="ir-value">
                                                                <span className="ir-value-policy">{e.policy}</span>
                                                                <span className="ir-value-raw">
                                                                    {friendlyValue(e.value)}
                                                                    <span className="ir-value-identity">{e.identity}</span>
                                                                </span>
                                                                <span className="ir-platform">{e.platform}</span>
                                                            </li>
                                                        ))}
                                                    </ul>
                                                    {row.doc && <DocLink title={row.doc.title} url={row.doc.url} />}
                                                </article>
                                            ))
                                        )}
                                    </section>
                                )}

                                <section className="ir-section">
                                    <h2 className="ir-h2">Fix these</h2>
                                    {visible.length === 0 ? (
                                        <p className="ir-empty">
                                            {report.findings.length === 0
                                                ? report.rows.every((r) => r.policy.unreadReason || r.policy.missingSettings)
                                                    ? 'Nothing in this export could be judged: its policies are listed under Files, and the checks they could have answered are under Could not check.'
                                                    : report.skippedGaps.length > 0
                                                      ? 'No rule tripped on the policies this tool could read. Some checks could not run on this export: they are under Could not check, and they are not findings.'
                                                      : 'No rule here tripped on this export. That is a good sign, not a clean bill of health: read the limits below.'
                                                : 'Nothing in this group. Try another filter.'}
                                        </p>
                                    ) : (
                                        <ul className="ir-findings">
                                            {(allFindings ? visible : visible.slice(0, LIST_PAGE)).map((f, i) => (
                                                <li key={`${f.ruleId}-${i}`} className="ir-finding">
                                                    <div className="ir-finding-head">
                                                        <SeverityDot severity={f.severity} />
                                                        <div className="ir-finding-text">
                                                            <span className="ir-title-row">
                                                                <span className="ir-finding-title">{f.title}</span>
                                                                {f.recommendation && <span className="ir-tag">recommendation</span>}
                                                            </span>
                                                            <span className="ir-finding-policy">
                                                                {f.policyName}
                                                                <span className="ir-platform">{f.platform}</span>
                                                            </span>
                                                        </div>
                                                    </div>
                                                    <p className="ir-seen">{f.seen}</p>
                                                    <p className="ir-why">{f.why}</p>
                                                    <DocLink title={f.doc.title} url={f.doc.url} />
                                                </li>
                                            ))}
                                        </ul>
                                    )}
                                    {!allFindings && visible.length > LIST_PAGE && (
                                        <button type="button" className="ir-btn ir-show-all" onClick={() => setAllFindings(true)}>
                                            Show all {visible.length} findings
                                        </button>
                                    )}
                                </section>

                                {report.missingGaps.length > 0 && (
                                    <section className="ir-section">
                                        <h2 className="ir-h2">Missing from the whole export</h2>
                                        <ul className="ir-gaps">
                                            {report.missingGaps.map((g) => (
                                                <GapItem key={g.id} gap={g} />
                                            ))}
                                        </ul>
                                    </section>
                                )}

                                {report.skippedGaps.length > 0 && (
                                    <section className="ir-section">
                                        <h2 className="ir-h2">Could not check</h2>
                                        <p className="ir-sub">
                                            {blockerSentence(report.blockers) ||
                                                'These checks could not run on this export. They are not findings: this tool is not saying the protection is missing, only that this export cannot show it.'}
                                        </p>
                                        <ul className="ir-gaps">
                                            {report.skippedGaps.map((g) => (
                                                <GapItem key={g.id} gap={g} />
                                            ))}
                                        </ul>
                                    </section>
                                )}

                                <section className="ir-section ir-baseline">
                                    <h2 className="ir-h2">Against Microsoft’s Windows security baseline</h2>
                                    <p className="ir-sub">
                                        {BASELINE.name}, version {BASELINE.version}. Dataset taken {BASELINE.takenOn} from{' '}
                                        <a className="ir-inline-link" href={BASELINE.sourceUrl} target="_blank" rel="noreferrer noopener">
                                            Microsoft Learn
                                        </a>
                                        . The page lists {BASELINE.documentedSettings} settings and sub-options for this version (
                                        {BASELINE.topLevelSettings} policies and {BASELINE.subOptions} sub-options). {baselineScore?.compared} are
                                        compared here; the other {BASELINE.documentedSettings - (baselineScore?.compared ?? 0)} are not judged.
                                    </p>
                                    <p className="ir-note">
                                        Setting identities come from a community-maintained dump of Microsoft Graph&rsquo;s settings catalog
                                        (royklo/IntuneSettingsCatalogData, release v2026-12-11, refreshed nightly from Graph), joined to each
                                        baseline setting through the CSP node path its Microsoft page publishes. It is not a Microsoft-published
                                        list, and the mapping is dated: it reflects that release and is not re-checked live, so a setting Microsoft
                                        has since added will show as not judged.
                                    </p>
                                    {baselineScore && baselineScore.set === 0 && (
                                        <p className="ir-note">This export does not set any of the baseline settings compared here.</p>
                                    )}
                                    {baselineScore && baselineScore.set > 0 && (
                                        <div className="ir-score">
                                            <div className="ir-score-main">
                                                <span className="ir-score-num">
                                                    {baselineScore.ok}/{baselineScore.set}
                                                </span>
                                                <span className="ir-score-label">
                                                    of the baseline settings this export sets match the baseline
                                                </span>
                                            </div>
                                            <div className="ir-score-parts">
                                                <span>{baselineScore.different} set differently</span>
                                                <span>{baselineScore.missing} baseline settings not set by this export</span>
                                            </div>
                                        </div>
                                    )}
                                    <button
                                        type="button"
                                        className="ir-btn ir-baseline-toggle"
                                        aria-expanded={baselineOpen}
                                        aria-controls="ir-baseline-list"
                                        onClick={() => setBaselineOpen((v) => !v)}
                                    >
                                        {baselineOpen
                                            ? `Hide the ${report.baseline.length} baseline settings`
                                            : `Show all ${report.baseline.length} baseline settings`}
                                    </button>
                                    {baselineOpen && (
                                    <ul id="ir-baseline-list" className="ir-baseline-list">
                                        {[...report.baseline]
                                            .sort((a, b) => severityRank(a.row.severity) - severityRank(b.row.severity))
                                            .map((b) => (
                                                <li key={b.row.id} className={`ir-baseline-row is-${b.status}`}>
                                                    <div className="ir-finding-head">
                                                        <SeverityDot severity={b.row.severity} />
                                                        <div className="ir-finding-text">
                                                            <span className="ir-finding-title">{b.row.name}</span>
                                                            <span className="ir-finding-policy">
                                                                Baseline: {b.row.expected}
                                                                <span className={`ir-platform ir-status-${b.status}`}>
                                                                    {b.status === 'ok' ? 'Matches' : b.status === 'different' ? 'Set differently' : 'Not set'}
                                                                </span>
                                                            </span>
                                                        </div>
                                                    </div>
                                                    {b.entries.length > 0 && (
                                                        <p className="ir-seen">
                                                            {b.entries
                                                                .map(
                                                                    (e) =>
                                                                        `${e.policy} = ${friendlyValue(e.value)}${
                                                                            b.row.map ? ` (${e.identity.split('.').pop()})` : ''
                                                                        }`,
                                                                )
                                                                .join(' · ')}
                                                        </p>
                                                    )}
                                                    <DocLink title={b.row.doc.title} url={b.row.doc.url} />
                                                </li>
                                            ))}
                                    </ul>
                                    )}
                                    <p className="ir-note">Severity labels here are this tool’s ranking, not Microsoft’s.</p>
                                </section>

                                <section className="ir-section ir-policies-section">
                                    <h2 className="ir-h2">Policies read</h2>
                                    <ul className="ir-policies">
                                        {(allPolicies ? report.rows : report.rows.slice(0, LIST_PAGE)).map((r) => (
                                            <li key={r.policy.id + r.policy.name} className="ir-policy">
                                                <span className="ir-policy-name">{r.policy.name}</span>
                                                <span className="ir-policy-meta">
                                                    {platformLabel(r.policy)} · {kindLabel(r.policy.kind)}
                                                </span>
                                                <span className={`ir-policy-count ${r.findings.length ? 'has' : ''}`}>
                                                    {r.findings.length ? `${r.findings.length} to fix` : 'No flags'}
                                                </span>
                                                {r.policy.missingSettings && (
                                                    <p className="ir-coverage">
                                                        This policy arrived without its settings, so it is listed but not judged. Export it properly:
                                                        Devices › Manage devices › Configuration › select the policy › ⋯ › Export JSON, then drop that file
                                                        here.
                                                    </p>
                                                )}
                                                {r.policy.emptySettings && <p className="ir-coverage">This policy has no settings of its own.</p>}
                                                {r.policy.unreadReason && (
                                                    <p className="ir-coverage">
                                                        This policy is {r.policy.unreadReason}. Nothing in it is judged.
                                                    </p>
                                                )}
                                            </li>
                                        ))}
                                    </ul>
                                    {!allPolicies && report.rows.length > LIST_PAGE && (
                                        <button type="button" className="ir-btn ir-show-all" onClick={() => setAllPolicies(true)}>
                                            Show all {report.rows.length} policies
                                        </button>
                                    )}
                                </section>
                                <section className="ir-section">
                                    <h2 className="ir-h2">What this cannot check</h2>
                                    <ul className="ir-cannot">
                                        {cannotCheck(CONCEPTS.reduce((n, c) => n + c.identities.length, 0)).map((line) => (
                                            <li key={line}>{line}</li>
                                        ))}
                                    </ul>
                                    <p className="ir-note">
                                        These limits are the reason the report is a short list and not a score. Read the linked page before you
                                        change a policy: the wording there is the source.
                                    </p>
                                </section>
                            </div>
                        </div>
                    </div>
                )}

                {report && docsOpen && (
                    <>
                        <div className="ir-scrim" onClick={() => setDocsOpen(false)} aria-hidden="true" />
                        <section
                            className="ir-panel"
                            role="dialog"
                            aria-modal="true"
                            aria-labelledby="ir-panel-title"
                            onKeyDown={(e) => {
                                if (e.key === 'Escape') setDocsOpen(false);
                            }}
                        >
                            <header className="ir-panel-head">
                                <div>
                                    <h2 id="ir-panel-title" className="ir-h2">
                                        Documentation
                                    </h2>
                                    <p className="ir-rail-sub">
                                        Every policy and every setting in the file, with its value, platform and type. Read on {READ_ON}. Use your
                                        browser’s print to keep a dated copy as PDF.
                                    </p>
                                </div>
                                <button type="button" className="ir-btn" onClick={() => setDocsOpen(false)} autoFocus>
                                    Close
                                </button>
                            </header>
                            <div className="ir-panel-body">
                                {(allDocs ? report.rows : report.rows.slice(0, LIST_PAGE)).map((r) => (
                                    <article key={`doc-${r.policy.id}-${r.policy.name}`} className="ir-doc-policy">
                                        <header>
                                            <h3 className="ir-result-title">{r.policy.name}</h3>
                                            <p className="ir-result-meta">
                                                {platformLabel(r.policy)} · {kindLabel(r.policy.kind)} · {entriesOf(r.policy).length} settings
                                                {r.policy.kind !== 'intent' && r.policy.assigned === false ? ' · not assigned' : ''}
                                            </p>
                                        </header>
                                        {r.policy.missingSettings ? (
                                            <p className="ir-coverage">
                                                No settings in this file for this policy. Export it from Intune (Devices › Manage devices ›
                                                Configuration › select the policy › ⋯ › Export JSON) and drop that file here.
                                            </p>
                                        ) : r.policy.emptySettings ? (
                                            <p className="ir-coverage">This policy has no settings of its own.</p>
                                        ) : r.policy.unreadReason ? (
                                            <p className="ir-coverage">This policy is {r.policy.unreadReason}.</p>
                                        ) : (
                                            <table className="ir-table">
                                                <colgroup>
                                                    <col className="ir-col-setting" />
                                                    <col />
                                                </colgroup>
                                                <thead>
                                                    <tr>
                                                        <th scope="col">Setting</th>
                                                        <th scope="col">Value</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    {entriesOf(r.policy).map((e, i) => {
                                                        const concept = conceptFor(e.kind, e.key);
                                                        return (
                                                            <tr key={`${e.key}-${i}`}>
                                                                <td>
                                                                    <span className="ir-table-name">{concept ? concept.label : e.key}</span>
                                                                    {concept && <span className="ir-value-identity">{e.key}</span>}
                                                                </td>
                                                                <td>{friendlyValue(e.value)}</td>
                                                            </tr>
                                                        );
                                                    })}
                                                </tbody>
                                            </table>
                                        )}
                                    </article>
                                ))}
                                {!allDocs && report.rows.length > LIST_PAGE && (
                                    <button type="button" className="ir-btn ir-show-all" onClick={() => setAllDocs(true)}>
                                        Show all {report.rows.length} in the documentation
                                    </button>
                                )}
                            </div>
                        </section>
                    </>
                )}

                <p className="ir-footer">
                    Checked in your browser. Nothing was uploaded, and this page makes no network requests. Rules follow the Microsoft
                    Learn pages linked above; last reviewed December 2026. {parsed?.ignored ? `${parsed.ignored} objects in the file were not policies and were skipped.` : ''}
                </p>
            </div>
        </Frame>
    );
}
