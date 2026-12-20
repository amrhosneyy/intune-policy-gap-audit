import { Doc, Severity } from './rules';
import { GENERATED_BASELINE_ROWS } from './generated-rows';
import { conceptById, conceptFor } from './catalog';

/**
 * Microsoft's Windows MDM security baseline, as published on Microsoft Learn.
 * Source page: https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings
 * Baseline: Security Baseline for Windows, version 26H2 (Windows 11 26H2).
 * Read on 19 December 2026. Only Microsoft's own baseline is used here; no CIS
 * content and no third-party baseline is embedded.
 *
 * The page lists 483 settings and sub-options for 26H2 (328 policies and 155
 * sub-options). 310 of them are matched to a setting identity this tool can look
 * up in an export: the 21 hand-checked rows below, plus 289 rows joined from the
 * catalogue. The other 173 are counted as not judged, never guessed.
 */
export const BASELINE = {
    name: 'Windows MDM security baseline',
    version: '26H2',
    takenOn: '19 December 2026',
    sourceUrl: 'https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings',
    documentedSettings: 483,
    topLevelSettings: 328,
    subOptions: 155,
};

export type BaselineRow = {
    id: string;
    name: string;
    expected: string;
    /** concept id in catalog.ts that supplies the identities to look for */
    conceptId: string;
    severity: Severity;
    doc: Doc;
    /** compare as a number instead of on/off */
    numeric?: number;
    /**
     * raw option values that satisfy the baseline, lower case. Needed where the
     * stored value is not an on/off word, e.g. DefaultInboundAction 1 = Block.
     */
    match?: string[];
    /**
     * Translates a stored value into the wording this row compares against, by
     * identity. A firewall profile carries the default action as a pair of booleans
     * (blocked / required) where the CSP stores 1 for Block and 0 for Allow.
     */
    map?: Record<string, Record<string, string>>;
};

const csp = (path: string, title: string): Doc => ({
    title,
    url: `https://learn.microsoft.com/en-us/windows/client-management/mdm/${path}`,
});

const fwCsp = (anchor: string, title: string): Doc => ({
    title,
    url: `https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp#${anchor}`,
});

const HAND_ROWS: BaselineRow[] = [
    {
        id: 'bl-real-time',
        name: 'Allow Realtime Monitoring',
        expected: 'Allowed',
        conceptId: 'def-real-time',
        severity: 'critical',
        doc: csp('policy-csp-defender#allowrealtimemonitoring', 'Defender CSP: AllowRealtimeMonitoring'),
    },
    {
        id: 'bl-cloud',
        name: 'Allow Cloud Protection',
        expected: 'Allowed',
        conceptId: 'def-cloud',
        severity: 'high',
        doc: csp('policy-csp-defender#allowcloudprotection', 'Defender CSP: AllowCloudProtection'),
    },
    {
        id: 'bl-behavior',
        name: 'Allow Behavior Monitoring',
        expected: 'Allowed',
        conceptId: 'def-behavior',
        severity: 'high',
        doc: csp('policy-csp-defender#allowbehaviormonitoring', 'Defender CSP: AllowBehaviorMonitoring'),
    },
    {
        id: 'bl-archive',
        name: 'Allow Archive Scanning',
        expected: 'Allowed',
        conceptId: 'def-archive',
        severity: 'medium',
        doc: csp('policy-csp-defender#allowarchivescanning', 'Defender CSP: AllowArchiveScanning'),
    },
    {
        id: 'bl-script',
        name: 'Allow Script Scanning',
        expected: 'Allowed',
        conceptId: 'def-script',
        severity: 'medium',
        doc: csp('policy-csp-defender#allowscriptscanning', 'Defender CSP: AllowScriptScanning'),
    },
    {
        id: 'bl-downloads',
        name: 'Allow scanning of all downloaded files and attachments',
        expected: 'Allowed',
        conceptId: 'def-downloads',
        severity: 'medium',
        doc: csp('policy-csp-defender#allowioavprotection', 'Defender CSP: AllowIOAVProtection'),
    },
    {
        id: 'bl-network',
        name: 'Enable Network Protection',
        expected: 'Enabled (block mode)',
        conceptId: 'def-network',
        severity: 'medium',
        doc: csp('policy-csp-defender#enablenetworkprotection', 'Defender CSP: EnableNetworkProtection'),
    },
    {
        id: 'bl-pua',
        name: 'PUA Protection',
        expected: 'PUA Protection on',
        conceptId: 'def-pua',
        severity: 'medium',
        doc: csp('policy-csp-defender#puaprotection', 'Defender CSP: PUAProtection'),
    },
    {
        id: 'bl-smartscreen',
        name: 'Enable Smart Screen In Shell',
        expected: 'Enabled',
        conceptId: 'ss-shell',
        severity: 'medium',
        doc: csp('policy-csp-smartscreen#enablesmartscreeninshell', 'SmartScreen CSP: EnableSmartScreenInShell'),
    },
    {
        id: 'bl-smartscreen-override',
        name: 'Prevent Override For Files In Shell',
        expected: 'Enabled',
        conceptId: 'ss-override',
        severity: 'medium',
        doc: csp('policy-csp-smartscreen#preventoverrideforfilesinshell', 'SmartScreen CSP: PreventOverrideForFilesInShell'),
    },
    {
        id: 'bl-inactivity',
        name: 'Interactive Logon Machine Inactivity Limit',
        expected: 'Configured: 900 seconds',
        conceptId: 'inactivity-limit',
        severity: 'high',
        numeric: 900,
        doc: csp(
            'policy-csp-LocalPoliciesSecurityOptions#interactivelogon_machineinactivitylimit',
            'LocalPoliciesSecurityOptions CSP: InteractiveLogon_MachineInactivityLimit',
        ),
    },
    {
        id: 'bl-blank-passwords',
        name: 'Accounts Limit Local Account Use Of Blank Passwords To Console Logon Only',
        expected: 'Enabled',
        conceptId: 'blank-passwords',
        severity: 'medium',
        doc: csp(
            'policy-csp-LocalPoliciesSecurityOptions#accounts_limitlocalaccountuseofblankpasswordstoconsolelogononly',
            'LocalPoliciesSecurityOptions CSP: Accounts_LimitLocalAccountUseOfBlankPasswordsToConsoleLogonOnly',
        ),
    },
    {
        id: 'bl-uac',
        name: 'User Account Control Run All Administrators In Admin Approval Mode',
        expected: 'Enabled',
        conceptId: 'uac-admin-approval',
        severity: 'high',
        doc: csp(
            'policy-csp-LocalPoliciesSecurityOptions#useraccountcontrol_runalladministratorsinadminapprovalmode',
            'LocalPoliciesSecurityOptions CSP: UserAccountControl_RunAllAdministratorsInAdminApprovalMode',
        ),
    },
    {
        id: 'bl-credential-guard',
        name: 'Credential Guard',
        expected: 'Enabled with UEFI lock',
        conceptId: 'credential-guard',
        severity: 'high',
        doc: csp('policy-csp-deviceguard#lsacfgflags', 'DeviceGuard CSP: LsaCfgFlags'),
    },
    {
        id: 'bl-fw-domain-on',
        name: 'Enable Domain Network Firewall',
        expected: 'True',
        conceptId: 'fw-domain',
        severity: 'high',
        match: ['true', '1'],
        doc: fwCsp('mdmstoredomainprofileenablefirewall', 'Firewall CSP: DomainProfile/EnableFirewall'),
    },
    {
        id: 'bl-fw-inbound',
        name: 'Default Inbound Action for Domain Profile',
        expected: 'Block',
        conceptId: 'fw-inbound-action',
        severity: 'high',
        match: ['1', 'block'],
        map: {
            'firewallProfileDomain.inboundConnectionsBlocked': { true: '1', false: '0' },
            'firewallProfileDomain.inboundConnectionsRequired': { true: '0', false: '1' },
        },
        doc: fwCsp('mdmstoredomainprofiledefaultinboundaction', 'Firewall CSP: DomainProfile/DefaultInboundAction'),
    },
    {
        id: 'bl-fw-outbound',
        name: 'Default Outbound Action',
        expected: 'Allow',
        conceptId: 'fw-outbound-action',
        severity: 'medium',
        match: ['0', 'allow'],
        map: {
            'firewallProfileDomain.outboundConnectionsRequired': { true: '0', false: '1' },
            'firewallProfileDomain.outboundConnectionsBlocked': { true: '1', false: '0' },
        },
        doc: fwCsp('mdmstoredomainprofiledefaultoutboundaction', 'Firewall CSP: DomainProfile/DefaultOutboundAction'),
    },
    {
        id: 'bl-fw-notifications',
        name: 'Disable Inbound Notifications',
        expected: 'True',
        conceptId: 'fw-notifications',
        severity: 'medium',
        match: ['true', '1'],
        map: {
            'firewallProfileDomain.inboundNotificationsBlocked': { true: 'true', false: 'false' },
        },
        doc: fwCsp('mdmstoredomainprofiledisableinboundnotifications', 'Firewall CSP: DomainProfile/DisableInboundNotifications'),
    },
    {
        id: 'bl-fw-log-dropped',
        name: 'Enable Log Dropped Packets',
        expected: 'Enable Logging Of Dropped Packets',
        conceptId: 'fw-log-dropped',
        severity: 'medium',
        match: ['true', '1'],
        doc: fwCsp('mdmstoredomainprofileenablelogdroppedpackets', 'Firewall CSP: DomainProfile/EnableLogDroppedPackets'),
    },
    {
        id: 'bl-fw-log-success',
        name: 'Enable Log Success Connections',
        expected: 'Enable Logging Of Successful Connections',
        conceptId: 'fw-log-success',
        severity: 'medium',
        match: ['true', '1'],
        doc: fwCsp('mdmstoredomainprofileenablelogsuccessconnections', 'Firewall CSP: DomainProfile/EnableLogSuccessConnections'),
    },
    {
        id: 'bl-fw-log-size',
        name: 'Log Max File Size',
        expected: 'Configured Value: 16384',
        conceptId: 'fw-log-size',
        severity: 'medium',
        numeric: 16384,
        doc: fwCsp('mdmstoredomainprofilelogmaxfilesize', 'Firewall CSP: DomainProfile/LogMaxFileSize'),
    },
];

/**
 * Rows joined from the catalog dump.
 *
 * A generated row names a settings-catalog definition ID. The concept that owns
 * that definition ID is the identity the rest of the page looks a setting up by,
 * so each row is re-pointed at its concept before it is used. A row whose concept
 * a hand-checked row already judges is dropped, so nothing is judged twice, and a
 * row that resolves to no concept at all is not shipped: it could only ever read
 * "Not set", which is a statement about this tool rather than about the export.
 */
const rows: BaselineRow[] = HAND_ROWS.filter((row) => conceptById(row.conceptId));
const judged = new Set(rows.map((row) => row.conceptId));

for (const g of GENERATED_BASELINE_ROWS) {
    const concept = conceptFor('catalog', g.conceptId);
    if (!concept || judged.has(concept.id)) continue;
    rows.push({
        id: g.id,
        name: g.name,
        expected: g.expected,
        conceptId: concept.id,
        severity: g.severity as Severity,
        doc: g.doc,
        match: g.match,
        numeric: g.numeric,
    });
    judged.add(concept.id);
}

export const BASELINE_ROWS: BaselineRow[] = rows;
