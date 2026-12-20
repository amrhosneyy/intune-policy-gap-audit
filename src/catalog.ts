import { Doc, DOCS, SETTING_KEYS } from './rules';
import { GENERATED_ROWS } from './generated-rows';

/**
 * A setting identity map across policy types.
 *
 * Configuration profiles and compliance policies store settings as Graph property
 * names. Settings Catalog policies store them as setting definition IDs, which are
 * the CSP path. The same protection therefore has two different names, and this is
 * the table that ties them together. Every entry below was checked against the
 * Microsoft page linked beside it. Anything not in this table keeps its raw name and
 * is shown as unconfirmed rather than matched on a guess.
 */
export type Identity = { kind: 'catalog' | 'property'; key: string };

export type Concept = {
    id: string;
    label: string;
    family: string;
    doc: Doc;
    identities: Identity[];
};

const c = (key: string): Identity => ({ kind: 'catalog', key: `device_vendor_msft_policy_config_${key}` });
const fw = (node: string): Identity => ({ kind: 'catalog', key: `vendor_msft_firewall_mdmstore_${node}` });
const bl = (node: string): Identity => ({ kind: 'catalog', key: `device_vendor_msft_bitlocker_${node}` });
const fwDoc = (anchor: string, title: string): Doc => ({
    title,
    url: `https://learn.microsoft.com/en-us/windows/client-management/mdm/firewall-csp#${anchor}`,
});
const blDoc = (anchor: string, title: string): Doc => ({
    title,
    url: `https://learn.microsoft.com/en-us/windows/client-management/mdm/bitlocker-csp#${anchor}`,
});
const p = (key: string): Identity => ({ kind: 'property', key });
/**
 * A settings-catalog definition ID always starts with the CSP vendor prefix; a
 * Graph property name never does. SETTING_KEYS lists both for each setting.
 */
const ids = (keys: string[]): Identity[] =>
    keys.map((key) => ({
        kind: /^(device|user)_vendor_msft_|^vendor_msft_/.test(key) ? ('catalog' as const) : ('property' as const),
        key,
    }));

export const CONCEPTS: Concept[] = [
    {
        id: 'def-real-time',
        label: 'Real-time protection',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: ids(SETTING_KEYS.defenderRealTime),
    },
    {
        id: 'def-cloud',
        label: 'Cloud-delivered protection',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: ids(SETTING_KEYS.defenderCloud),
    },
    {
        id: 'def-behavior',
        label: 'Behaviour monitoring',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: ids(SETTING_KEYS.defenderBehavior),
    },
    {
        id: 'def-archive',
        label: 'Archive scanning',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: ids(SETTING_KEYS.defenderArchive),
    },
    {
        id: 'def-script',
        label: 'Script scanning',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: ids(SETTING_KEYS.defenderScript),
    },
    {
        id: 'def-downloads',
        label: 'Scanning downloaded files and attachments',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: ids(SETTING_KEYS.defenderDownloads),
    },
    {
        id: 'def-network',
        label: 'Network protection',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: ids(SETTING_KEYS.defenderNetwork),
    },
    {
        id: 'def-pua',
        label: 'Potentially unwanted applications',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: ids(SETTING_KEYS.defenderPua),
    },
    {
        id: 'def-asr',
        label: 'Attack surface reduction rules',
        family: 'Defender Antivirus',
        doc: DOCS.asr,
        identities: ids(SETTING_KEYS.defenderAsr),
    },
    {
        id: 'def-cloud-level',
        label: 'Cloud block level',
        family: 'Defender Antivirus',
        doc: DOCS.antivirus,
        identities: [c('defender_cloudblocklevel'), p('defenderCloudBlockLevel')],
    },
    {
        id: 'ss-shell',
        label: 'SmartScreen in Windows',
        family: 'SmartScreen',
        doc: DOCS.smartscreen,
        // the ADMX policy that maps to the SmartScreen shell setting is documented on the
        // SmartScreen CSP page as the group policy mapping of EnableSmartScreenInShell
        identities: [
            ...ids(SETTING_KEYS.smartScreenShell),
            { kind: 'catalog', key: 'device_vendor_msft_policy_config_admx_windowsexplorer_enablesmartscreen' },
        ],
    },
    {
        id: 'ss-level',
        label: 'SmartScreen level (warn or block)',
        family: 'SmartScreen',
        doc: DOCS.smartscreen,
        identities: [
            { kind: 'catalog', key: 'device_vendor_msft_policy_config_admx_windowsexplorer_enablesmartscreen_enablesmartscreendropdown' },
        ],
    },
    {
        id: 'ss-override',
        label: 'SmartScreen override for files',
        family: 'SmartScreen',
        doc: DOCS.smartscreen,
        identities: ids(SETTING_KEYS.smartScreenOverride),
    },
    {
        id: 'fw-domain',
        label: 'Domain network firewall',
        family: 'Firewall',
        doc: DOCS.firewall,
        identities: ids(SETTING_KEYS.firewallDomain),
    },
    {
        id: 'fw-inbound-action',
        label: 'Default inbound action (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofiledefaultinboundaction', 'Firewall CSP: DomainProfile/DefaultInboundAction'),
        // the profile carries the action as the pair blocked / required
        identities: [
            fw('domainprofile_defaultinboundaction'),
            p('firewallProfileDomain.inboundConnectionsBlocked'),
            p('firewallProfileDomain.inboundConnectionsRequired'),
        ],
    },
    {
        id: 'fw-outbound-action',
        label: 'Default outbound action (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofiledefaultoutboundaction', 'Firewall CSP: DomainProfile/DefaultOutboundAction'),
        identities: [
            fw('domainprofile_defaultoutboundaction'),
            p('firewallProfileDomain.outboundConnectionsRequired'),
            p('firewallProfileDomain.outboundConnectionsBlocked'),
        ],
    },
    {
        id: 'fw-notifications',
        label: 'Inbound notifications (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofiledisableinboundnotifications', 'Firewall CSP: DomainProfile/DisableInboundNotifications'),
        identities: [fw('domainprofile_disableinboundnotifications'), p('firewallProfileDomain.inboundNotificationsBlocked')],
    },
    {
        id: 'fw-log-dropped',
        label: 'Log dropped packets (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofileenablelogdroppedpackets', 'Firewall CSP: DomainProfile/EnableLogDroppedPackets'),
        identities: [fw('domainprofile_enablelogdroppedpackets')],
    },
    {
        id: 'fw-log-success',
        label: 'Log successful connections (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofileenablelogsuccessconnections', 'Firewall CSP: DomainProfile/EnableLogSuccessConnections'),
        identities: [fw('domainprofile_enablelogsuccessconnections')],
    },
    {
        id: 'fw-log-size',
        label: 'Log maximum file size (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofilelogmaxfilesize', 'Firewall CSP: DomainProfile/LogMaxFileSize'),
        identities: [fw('domainprofile_logmaxfilesize')],
    },
    {
        id: 'fw-log-path',
        label: 'Log file path (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofilelogfilepath', 'Firewall CSP: DomainProfile/LogFilePath'),
        identities: [fw('domainprofile_logfilepath')],
    },
    {
        id: 'fw-merge-local-policy',
        label: 'Allow local policy merge (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofileallowlocalpolicymerge', 'Firewall CSP: DomainProfile/AllowLocalPolicyMerge'),
        identities: [fw('domainprofile_allowlocalpolicymerge')],
    },
    {
        id: 'fw-merge-local-ipsec',
        label: 'Allow local IPsec policy merge (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofileallowlocalipsecpolicymerge', 'Firewall CSP: DomainProfile/AllowLocalIpsecPolicyMerge'),
        identities: [fw('domainprofile_allowlocalipsecpolicymerge')],
    },
    {
        id: 'fw-shielded',
        label: 'Shielded mode (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofileshielded', 'Firewall CSP: DomainProfile/Shielded'),
        identities: [fw('domainprofile_shielded')],
    },
    {
        id: 'fw-stealth',
        label: 'Stealth mode disabled (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofiledisablestealthmode', 'Firewall CSP: DomainProfile/DisableStealthMode'),
        identities: [fw('domainprofile_disablestealthmode')],
    },
    {
        id: 'fw-stealth-ipsec',
        label: 'Stealth mode exemption for IPsec (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofiledisablestealthmodeipsecsecuredpacketexemption', 'Firewall CSP: DomainProfile/DisableStealthModeIpsecSecuredPacketExemption'),
        identities: [fw('domainprofile_disablestealthmodeipsecsecuredpacketexemption')],
    },
    {
        id: 'fw-unicast',
        label: 'Disable unicast responses to multicast (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofiledisableunicastresponsestomulticastbroadcast', 'Firewall CSP: DomainProfile/DisableUnicastResponsesToMulticastBroadcast'),
        identities: [fw('domainprofile_disableunicastresponsestomulticastbroadcast')],
    },
    {
        id: 'fw-authapps-merge',
        label: 'Allow auth apps user preference merge (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofileauthappsallowuserprefmerge', 'Firewall CSP: DomainProfile/AuthAppsAllowUserPrefMerge'),
        identities: [fw('domainprofile_authappsallowuserprefmerge')],
    },
    {
        id: 'fw-globalports-merge',
        label: 'Allow global port user preference merge (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofileglobalportsallowuserprefmerge', 'Firewall CSP: DomainProfile/GlobalPortsAllowUserPrefMerge'),
        identities: [fw('domainprofile_globalportsallowuserprefmerge')],
    },
    {
        id: 'fw-log-ignored',
        label: 'Log ignored rules (domain profile)',
        family: 'Firewall',
        doc: fwDoc('mdmstoredomainprofileenablelogignoredrules', 'Firewall CSP: DomainProfile/EnableLogIgnoredRules'),
        identities: [fw('domainprofile_enablelogignoredrules')],
    },
    {
        id: 'fw-private',
        label: 'Private network firewall',
        family: 'Firewall',
        doc: DOCS.firewall,
        identities: ids(SETTING_KEYS.firewallPrivate),
    },
    {
        id: 'fw-public',
        label: 'Public network firewall',
        family: 'Firewall',
        doc: DOCS.firewall,
        identities: ids(SETTING_KEYS.firewallPublic),
    },
    {
        id: 'bl-device',
        label: 'BitLocker device encryption',
        family: 'BitLocker',
        doc: DOCS.bitlocker,
        identities: [...ids(SETTING_KEYS.bitLockerDevice), p('storageRequireEncryption'), p('bitLockerEnabled')],
    },
    {
        id: 'bl-startup',
        label: 'BitLocker TPM startup authentication',
        family: 'BitLocker',
        doc: DOCS.bitlocker,
        identities: ids(SETTING_KEYS.bitLockerStartup),
    },
    {
        id: 'bl-recovery',
        label: 'BitLocker recovery options for OS drives',
        family: 'BitLocker',
        doc: blDoc('systemdrivesrecoveryoptions', 'BitLocker CSP: SystemDrivesRecoveryOptions'),
        identities: [bl('systemdrivesrecoveryoptions')],
    },
    {
        id: 'bl-recovery-key-usage',
        label: 'Recovery key storage for OS drives',
        family: 'BitLocker',
        doc: blDoc('systemdrivesrecoveryoptions', 'BitLocker CSP: SystemDrivesRecoveryOptions'),
        identities: [bl('systemdrivesrecoveryoptions_osrecoverykeyusagedropdown_name')],
    },
    {
        id: 'bl-recovery-password-usage',
        label: 'Recovery password storage for OS drives',
        family: 'BitLocker',
        doc: blDoc('systemdrivesrecoveryoptions', 'BitLocker CSP: SystemDrivesRecoveryOptions'),
        identities: [bl('systemdrivesrecoveryoptions_osrecoverypasswordusagedropdown_name')],
    },
    {
        id: 'bl-recovery-dra',
        label: 'Data recovery agent allowed for OS drives',
        family: 'BitLocker',
        doc: blDoc('systemdrivesrecoveryoptions', 'BitLocker CSP: SystemDrivesRecoveryOptions'),
        identities: [bl('systemdrivesrecoveryoptions_osallowdra_name')],
    },
    {
        id: 'bl-recovery-ad-backup',
        label: 'Save OS drive recovery info to AD DS',
        family: 'BitLocker',
        doc: blDoc('systemdrivesrecoveryoptions', 'BitLocker CSP: SystemDrivesRecoveryOptions'),
        identities: [bl('systemdrivesrecoveryoptions_osactivedirectorybackup_name')],
    },
    {
        id: 'bl-recovery-ad-content',
        label: 'What gets saved to AD DS for OS drives',
        family: 'BitLocker',
        doc: blDoc('systemdrivesrecoveryoptions', 'BitLocker CSP: SystemDrivesRecoveryOptions'),
        identities: [bl('systemdrivesrecoveryoptions_osactivedirectorybackupdropdown_name')],
    },
    {
        id: 'bl-recovery-ad-required',
        label: 'Require AD DS backup before BitLocker is enabled',
        family: 'BitLocker',
        doc: blDoc('systemdrivesrecoveryoptions', 'BitLocker CSP: SystemDrivesRecoveryOptions'),
        identities: [bl('systemdrivesrecoveryoptions_osrequireactivedirectorybackup_name')],
    },
    {
        id: 'bl-recovery-hide-page',
        label: 'Hide recovery options in the BitLocker wizard',
        family: 'BitLocker',
        doc: blDoc('systemdrivesrecoveryoptions', 'BitLocker CSP: SystemDrivesRecoveryOptions'),
        identities: [bl('systemdrivesrecoveryoptions_oshiderecoverypage_name')],
    },
    {
        id: 'password-required',
        label: 'Device password required',
        family: 'Device compliance',
        doc: DOCS.winCompliance,
        identities: [p('passwordRequired'), p('passcodeRequired')],
    },
    {
        id: 'password-length',
        label: 'Minimum password length',
        family: 'Device compliance',
        doc: DOCS.baseline,
        identities: [p('passwordMinimumLength'), p('passcodeMinimumLength')],
    },
    {
        id: 'password-type',
        label: 'Password type',
        family: 'Device compliance',
        doc: DOCS.androidCompliance,
        identities: [p('passwordRequiredType'), p('passcodeRequiredType')],
    },
    {
        id: 'password-idle',
        label: 'Lock after inactivity',
        family: 'Device compliance',
        doc: DOCS.winCompliance,
        identities: [p('passwordMinutesOfInactivityBeforeLock'), p('passcodeMinutesOfInactivityBeforeLock')],
    },
    {
        id: 'screen-timeout',
        label: 'Screen timeout on inactivity',
        family: 'Device configuration',
        doc: DOCS.restrictions,
        identities: [p('passwordMinutesOfInactivityBeforeScreenTimeout')],
    },
    {
        id: 'simple-password',
        label: 'Block simple passwords',
        family: 'Device compliance',
        doc: DOCS.winCompliance,
        identities: [p('passwordBlockSimple'), p('passcodeBlockSimple')],
    },
    {
        id: 'jailbreak',
        label: 'Block jailbroken or rooted devices',
        family: 'Device compliance',
        doc: DOCS.iosCompliance,
        identities: [p('securityBlockJailbrokenDevices')],
    },
    {
        id: 'min-os',
        label: 'Minimum OS version',
        family: 'Device compliance',
        doc: DOCS.winCompliance,
        identities: [p('osMinimumVersion')],
    },
    {
        id: 'threat-level',
        label: 'Device threat level',
        family: 'Device compliance',
        doc: DOCS.androidCompliance,
        identities: [p('deviceThreatProtectionRequiredSecurityLevel'), p('deviceThreatProtectionEnabled')],
    },
    {
        id: 'inactivity-limit',
        label: 'Interactive logon machine inactivity limit',
        family: 'Local security',
        doc: DOCS.baseline,
        identities: [c('localpoliciessecurityoptions_interactivelogon_machineinactivitylimit')],
    },
    {
        id: 'uac-admin-approval',
        label: 'UAC: admins run in Admin Approval Mode',
        family: 'Local security',
        doc: DOCS.baseline,
        identities: [c('localpoliciessecurityoptions_useraccountcontrol_runalladministratorsinadminapprovalmode')],
    },
    {
        id: 'blank-passwords',
        label: 'Local accounts with blank passwords limited to console',
        family: 'Local security',
        doc: DOCS.baseline,
        identities: [c('localpoliciessecurityoptions_accounts_limitlocalaccountuseofblankpasswordstoconsolelogononly')],
    },
    {
        id: 'credential-guard',
        label: 'Credential Guard',
        family: 'Local security',
        doc: DOCS.baseline,
        identities: [c('deviceguard_lsacfgflags')],
    },
];


/** turns a stored value into a comparable state, or leaves the raw text alone */
export function normalize(value: string): { state: 'on' | 'off' | 'other'; text: string } {
    const v = value.trim().toLowerCase();
    if (['true', '1', 'enabled', 'allowed', 'allow', 'block', 'on', 'yes', 'require'].includes(v)) return { state: 'on', text: 'on' };
    if (['false', '0', 'disabled', 'blocked', 'not allowed', 'off', 'no', 'none'].includes(v)) return { state: 'off', text: 'off' };
    return { state: 'other', text: value.trim() };
}

/** the value exactly as the policy stores it, which is what an admin needs to check */
export function friendlyValue(value: string): string {
    const v = value.trim();
    return v === '' ? '(empty)' : v;
}

/**
 * Rows joined from the catalog dump are added only when no hand-checked concept already
 * claims that definition ID. They give the setting a readable name and a doc link.
 */
const claimed = new Set(CONCEPTS.flatMap((c) => c.identities.map((i) => `${i.kind}:${i.key}`)));
for (const g of GENERATED_ROWS) {
    const key = `catalog:${g.id}`;
    if (claimed.has(key)) continue;
    CONCEPTS.push({
        id: g.id,
        label: g.label,
        family: g.family,
        doc: { title: g.label, url: g.doc },
        identities: [{ kind: 'catalog', key: g.id }],
    });
    claimed.add(key);
}

/**
 * The lookups are built after the generated rows have been added, so a row that
 * names a settings-catalog definition ID resolves to whichever concept owns it,
 * hand-written or generated.
 */
const byIdentity = new Map<string, Concept>();
const byId = new Map<string, Concept>();
for (const concept of CONCEPTS) {
    byId.set(concept.id, concept);
    for (const identity of concept.identities) byIdentity.set(`${identity.kind}:${identity.key}`, concept);
}

export function conceptFor(kind: 'catalog' | 'property', key: string): Concept | undefined {
    return byIdentity.get(`${kind}:${key}`);
}

export function conceptById(id: string): Concept | undefined {
    return byId.get(id);
}
