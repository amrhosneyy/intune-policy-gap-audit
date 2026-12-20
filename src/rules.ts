// Rule catalogue. Every rule cites the Microsoft Learn page an admin can read
// to check the claim. Only settings documented on those pages are checked, and
// every property name below is one the Graph resource for that policy type
// declares: windows10CompliancePolicy, iosCompliancePolicy,
// androidCompliancePolicy, windows10EndpointProtectionConfiguration (beta) and
// windowsFirewallNetworkProfile.

export type Severity = 'critical' | 'high' | 'medium' | 'info';
export type Kind = 'compliance' | 'config' | 'settingsCatalog' | 'intent';

export type Doc = { title: string; url: string };

export const DOCS = {
    winCompliance: {
        title: 'Windows compliance settings in Intune',
        url: 'https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-windows-settings',
    },
    iosCompliance: {
        title: 'iOS/iPadOS compliance settings in Intune',
        url: 'https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-ios-ipados-settings',
    },
    androidCompliance: {
        title: 'Android Enterprise compliance settings in Intune',
        url: 'https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-android-enterprise-settings',
    },
    androidAdminCompliance: {
        title: 'Compliance settings for Android device administrator in Intune',
        url: 'https://learn.microsoft.com/en-us/intune/device-security/compliance/ref-android-administrator-settings',
    },
    androidRestrictions: {
        title: 'Device restriction settings for Android device administrator in Intune',
        url: 'https://learn.microsoft.com/en-us/intune/device-configuration/templates/ref-device-restrictions-android',
    },
    antivirus: {
        title: 'Windows antivirus policy settings for Microsoft Defender Antivirus',
        url: 'https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/ref-antivirus-defender-settings-windows',
    },
    firewall: {
        title: 'Intune endpoint security firewall settings',
        url: 'https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/ref-firewall-settings',
    },
    bitlocker: {
        title: 'Encrypt Windows devices with BitLocker using Intune',
        url: 'https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/encrypt-bitlocker-windows',
    },
    baseline: {
        title: "Default configuration of Intune's Windows security baselines",
        url: 'https://learn.microsoft.com/en-us/intune/device-security/security-baselines/ref-windows-mdm-settings',
    },
    asr: {
        title: 'Attack surface reduction rules reference',
        url: 'https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference',
    },
    smartscreen: {
        title: 'Available Microsoft Defender SmartScreen settings',
        url: 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/available-settings',
    },
    assign: {
        title: 'Assign policies in Microsoft Intune',
        url: 'https://learn.microsoft.com/en-us/intune/device-configuration/assign-device-profile',
    },
    updateRings: {
        title: 'Update rings policy settings in Intune',
        url: 'https://learn.microsoft.com/en-us/intune/device-updates/windows/ref-update-ring-settings',
    },
    restrictions: {
        title: 'Device restriction settings for Windows devices',
        url: 'https://learn.microsoft.com/en-us/intune/device-configuration/templates/ref-device-restrictions-windows',
    },
    catalog: {
        title: 'Create a policy using settings catalog',
        url: 'https://learn.microsoft.com/en-us/intune/device-configuration/settings-catalog/',
    },
    accountProtection: {
        title: 'Account protection settings with endpoint security policies',
        url: 'https://learn.microsoft.com/en-us/intune/device-configuration/endpoint-security/account-protection',
    },
} satisfies Record<string, Doc>;

export type Finding = {
    ruleId: string;
    severity: Severity;
    title: string;
    seen: string;
    why: string;
    doc: Doc;
    policyName: string;
    platform: string;
    /** the tool's recommendation rather than something Microsoft requires */
    recommendation?: boolean;
};

export type PolicyView = {
    id: string;
    name: string;
    kind: Kind;
    platform: string;
    raw: Record<string, unknown>;
    /** flattened settings-catalog settings: definitionId -> readable value */
    settings: Record<string, string>;
    /** every readable setting in this policy, keyed by property name or definition id */
    entries: { kind: 'catalog' | 'property'; key: string; value: string }[];
    /** a Settings Catalog policy that arrived without its settings */
    missingSettings: boolean;
    /** a Settings Catalog policy that carries no settings of its own */
    emptySettings: boolean;
    /** set when this tool does not read this policy type at all */
    unreadReason: string | null;
    assigned: boolean | null;
};

/**
 * Where a setting is stored, by policy type.
 *
 * A configuration or compliance policy stores settings as Graph property names.
 * A Settings Catalog policy stores the same setting under its definition ID, which
 * is the CSP path lower-cased. Each entry below lists both, property first, and a
 * rule reads whichever the policy in hand carries. Definition IDs were checked
 * against the settings catalog dump the page names (royklo/IntuneSettingsCatalogData,
 * release v2026-12-11); property names against the Graph resource docs.
 */
export const SETTING_KEYS = {
    defenderRealTime: ['defenderAllowRealTimeMonitoring', 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring'],
    defenderCloud: ['defenderAllowCloudProtection', 'device_vendor_msft_policy_config_defender_allowcloudprotection'],
    defenderBehavior: ['defenderAllowBehaviorMonitoring', 'device_vendor_msft_policy_config_defender_allowbehaviormonitoring'],
    defenderArchive: ['defenderAllowScanArchiveFiles', 'device_vendor_msft_policy_config_defender_allowarchivescanning'],
    defenderScript: [
        'defenderAllowScanScriptsLoadedInInternetExplorer',
        'device_vendor_msft_policy_config_defender_allowscriptscanning',
    ],
    defenderDownloads: ['defenderAllowScanDownloads', 'device_vendor_msft_policy_config_defender_allowioavprotection'],
    defenderNetwork: ['defenderNetworkProtectionType', 'device_vendor_msft_policy_config_defender_enablenetworkprotection'],
    defenderPua: ['defenderPotentiallyUnwantedAppAction', 'device_vendor_msft_policy_config_defender_puaprotection'],
    defenderAsr: ['device_vendor_msft_policy_config_defender_attacksurfacereductionrules'],
    smartScreenShell: [
        'smartScreenEnableInShell',
        'device_vendor_msft_policy_config_smartscreen_enablesmartscreeninshell',
        // the Administrative Templates policy "Configure Windows Defender SmartScreen";
        // its Disabled option is the value a real CIS baseline export carries
        'device_vendor_msft_policy_config_admx_windowsexplorer_enablesmartscreen',
    ],
    smartScreenOverride: ['smartScreenBlockOverrideForFiles', 'device_vendor_msft_policy_config_smartscreen_preventoverrideforfilesinshell'],
    bitLockerDevice: ['bitLockerEncryptDevice', 'device_vendor_msft_bitlocker_requiredeviceencryption'],
    bitLockerStartup: [
        'bitLockerSystemDrivePolicy.startupAuthenticationRequired',
        'device_vendor_msft_bitlocker_systemdrivesrequirestartupauthentication',
    ],
    firewallDomain: ['firewallProfileDomain.firewallEnabled', 'vendor_msft_firewall_mdmstore_domainprofile_enablefirewall'],
    firewallPrivate: ['firewallProfilePrivate.firewallEnabled', 'vendor_msft_firewall_mdmstore_privateprofile_enablefirewall'],
    firewallPublic: ['firewallProfilePublic.firewallEnabled', 'vendor_msft_firewall_mdmstore_publicprofile_enablefirewall'],
    storageEncryption: ['storageRequireEncryption'],
};

/**
 * The Defender settings above are published in two spellings. The beta resource carries
 * defenderAllowX and defenderDisableX side by side, and the Settings Catalog carries
 * both the Allow* definition IDs and the Administrative Templates policies that turn
 * the same protection off. A policy that uses the Disable* form is turning the
 * protection off, so every rule that reads one of these settings reads both.
 */
export const DEFENDER_OFF_KEYS: Record<string, string[]> = {
    defenderRealTime: [
        'defenderDisableRealTimeMonitoring',
        'device_vendor_msft_policy_config_admx_microsoftdefenderantivirus_disablerealtimemonitoring',
    ],
    defenderCloud: ['defenderDisableCloudProtection'],
    defenderBehavior: [
        'defenderDisableBehaviorMonitoring',
        'device_vendor_msft_policy_config_admx_microsoftdefenderantivirus_realtimeprotection_disablebehaviormonitoring',
    ],
    defenderArchive: [
        'defenderDisableScanArchiveFiles',
        'device_vendor_msft_policy_config_admx_microsoftdefenderantivirus_scan_disablearchivescanning',
    ],
    defenderScript: ['defenderDisableScanScriptsLoadedInInternetExplorer'],
    defenderDownloads: [
        'defenderDisableScanDownloads',
        'device_vendor_msft_policy_config_admx_microsoftdefenderantivirus_realtimeprotection_disableioavprotection',
    ],
};

/** the three firewall profiles, as the property block and the settings catalog name them */
const FIREWALL_PROFILES = [
    {
        property: 'firewallProfileDomain',
        enabled: 'vendor_msft_firewall_mdmstore_domainprofile_enablefirewall',
        inbound: 'vendor_msft_firewall_mdmstore_domainprofile_defaultinboundaction',
    },
    {
        property: 'firewallProfilePrivate',
        enabled: 'vendor_msft_firewall_mdmstore_privateprofile_enablefirewall',
        inbound: 'vendor_msft_firewall_mdmstore_privateprofile_defaultinboundaction',
    },
    {
        property: 'firewallProfilePublic',
        enabled: 'vendor_msft_firewall_mdmstore_publicprofile_enablefirewall',
        inbound: 'vendor_msft_firewall_mdmstore_publicprofile_defaultinboundaction',
    },
];

type Rule = {
    id: string;
    severity: Severity;
    kind: Kind | 'any';
    platform?: RegExp;
    title: string;
    why: string;
    doc: Doc | ((p: PolicyView) => Doc);
    /** the tool's recommendation rather than something Microsoft requires */
    recommendation?: boolean;
    /** returns the observed value when the risky state is present */
    check: (p: PolicyView) => string | null;
};

const asObj = (v: unknown): Record<string, unknown> | null =>
    v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;

/**
 * The value a policy stores for a setting, read from the property of a
 * configuration or compliance policy or from the definition ID of a Settings
 * Catalog policy. Null when the policy does not set it at all.
 */
export function readSetting(p: PolicyView, key: string): string | null {
    const raw = p.raw[key];
    if (typeof raw === 'boolean') return raw ? 'true' : 'false';
    if (typeof raw === 'number') return String(raw);
    if (typeof raw === 'string') return raw;
    const stored = p.settings[key];
    return stored === undefined ? null : stored;
}

const ON_WORDS = ['true', '1', 'enabled', 'allowed', 'on', 'yes', 'block', 'require', 'required'];
const OFF_WORDS = ['false', '0', 'disabled', 'blocked', 'off', 'no', 'not allowed', 'none'];

export type Hit = { key: string; value: string; on: boolean };

/**
 * Reads a Defender setting in either spelling. Allow* on means protection on;
 * Disable* true means protection off, so the polarity flips for that key.
 */
export function defenderState(p: PolicyView, name: keyof typeof SETTING_KEYS): Hit | null {
    const allow = onOff(p, SETTING_KEYS[name] ?? []);
    if (allow) return allow;
    const off = onOff(p, DEFENDER_OFF_KEYS[name] ?? []);
    if (off) return { key: off.key, value: off.value, on: !off.on };
    return null;
}

/** the first of these keys the policy sets, read as on or off */
export function onOff(p: PolicyView, keys: string[]): Hit | null {
    for (const key of keys) {
        const value = readSetting(p, key);
        if (value === null) continue;
        const v = value.trim().toLowerCase();
        if (ON_WORDS.includes(v)) return { key, value, on: true };
        if (OFF_WORDS.includes(v)) return { key, value, on: false };
    }
    return null;
}

/** the first of these keys the policy sets, whatever its value */
export function firstSet(p: PolicyView, keys: string[]): Hit | null {
    for (const key of keys) {
        const value = readSetting(p, key);
        if (value !== null) return { key, value, on: false };
    }
    return null;
}

/**
 * Reads an enum-valued setting the way Defender documents it: enabled, disabled
 * or audit only. Settings Catalog stores the same choice as 1, 0 or 2.
 */
function enumState(value: string): 'on' | 'off' | 'audit' | 'other' {
    const v = value.trim().toLowerCase();
    if (['enable', 'enabled', '1', 'allowed', 'block', 'blocked', 'true', 'on'].includes(v)) return 'on';
    if (['userdefined', 'notconfigured', 'disabled', 'disable', '0', 'off', 'false', 'none'].includes(v)) return 'off';
    if (['auditmode', 'audit', '2'].includes(v)) return 'audit';
    return 'other';
}

const ASR_PREFIX = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_';

/**
 * ASR arrives in two shapes. A Settings Catalog policy sets one definition ID per
 * rule; an endpoint protection profile sets one property per rule, in two spellings
 * (defenderX and defenderXType) for the same rule. Each group below is one rule.
 */
const ASR_PROFILE_RULES: string[][] = [
    ['defenderAdobeReaderLaunchChildProcess'],
    ['defenderOfficeAppsOtherProcessInjection', 'defenderOfficeAppsOtherProcessInjectionType'],
    ['defenderOfficeCommunicationAppsLaunchChildProcess'],
    ['defenderOfficeAppsExecutableContentCreationOrLaunch', 'defenderOfficeAppsExecutableContentCreationOrLaunchType'],
    ['defenderOfficeAppsLaunchChildProcess', 'defenderOfficeAppsLaunchChildProcessType'],
    ['defenderOfficeMacroCodeAllowWin32Imports', 'defenderOfficeMacroCodeAllowWin32ImportsType'],
    ['defenderScriptObfuscatedMacroCode', 'defenderScriptObfuscatedMacroCodeType'],
    ['defenderScriptDownloadedPayloadExecution', 'defenderScriptDownloadedPayloadExecutionType'],
    ['defenderPreventCredentialStealingType'],
    ['defenderProcessCreation', 'defenderProcessCreationType'],
    ['defenderUntrustedUSBProcess', 'defenderUntrustedUSBProcessType'],
    ['defenderUntrustedExecutable', 'defenderUntrustedExecutableType'],
    ['defenderEmailContentExecution', 'defenderEmailContentExecutionType'],
    ['defenderAdvancedRansomewareProtectionType'],
    ['defenderBlockPersistenceThroughWmiType'],
];

/** the ASR rules a policy sets, from Settings Catalog definition IDs or profile properties */
function asrRules(p: PolicyView): { key: string; mode: string }[] {
    const out = Object.entries(p.settings)
        .filter(([key]) => key.startsWith(ASR_PREFIX) && !key.endsWith('_perruleexclusions'))
        .map(([key, value]) => ({ key, mode: value.trim().toLowerCase() }));
    for (const group of ASR_PROFILE_RULES) {
        const key = group.find((name) => p.raw[name] !== undefined);
        if (!key) continue;
        const raw = String(p.raw[key]).trim().toLowerCase();
        // 'userDefined' and 'notConfigured' mean the policy leaves the rule alone
        if (raw === 'userdefined' || raw === 'notconfigured') continue;
        out.push({ key, mode: raw });
    }
    return out;
}

/**
 * The Android policy types that carry a real encryption requirement. Microsoft's
 * Android Enterprise compliance page says encryption does not have to be configured
 * there because those devices enforce it, so work-profile and device-owner policies
 * are deliberately left alone.
 */
const ANDROID_DEVICE_ADMIN = new Set([
    '#microsoft.graph.androidcompliancepolicy',
    '#microsoft.graph.androidgeneraldeviceconfiguration',
]);

const complianceDoc = (p: PolicyView): Doc =>
    p.platform === 'iOS' ? DOCS.iosCompliance : p.platform === 'Android' ? DOCS.androidCompliance : DOCS.winCompliance;

const RULES: Rule[] = [
    // ---------------- compliance policies ----------------
    {
        id: 'comp-password-required',
        severity: 'high',
        kind: 'compliance',
        title: 'Device password or passcode is not required',
        why: "A compliance policy that does not require a password marks no device non-compliant for having none. Microsoft's compliance reference lists a password requirement for Windows, iOS and Android.",
        doc: complianceDoc,
        check: (p) => {
            const key = p.platform === 'iOS' ? 'passcodeRequired' : 'passwordRequired';
            const hit = onOff(p, [key]);
            return hit && !hit.on ? `${hit.key} = No` : null;
        },
    },
    {
        id: 'comp-password-length',
        severity: 'medium',
        kind: 'compliance',
        platform: /Windows/,
        title: 'Minimum password length is under the baseline of 14',
        why: "Microsoft's Windows security baseline sets Min Device Password Length to 14 for Windows devices. A Windows compliance policy that allows fewer than 14 characters enforces a weaker floor than the baseline.",
        doc: DOCS.baseline,
        check: (p) => {
            const v = p.raw['passwordMinimumLength'];
            return typeof v === 'number' && v > 0 && v < 14 ? `Minimum length = ${v}` : null;
        },
    },
    {
        id: 'comp-password-type-default',
        severity: 'medium',
        kind: 'compliance',
        platform: /iOS|Android/,
        title: 'Password type is left at device default',
        why: 'The Android compliance documentation warns that the OS might not require a device password by default, so "Device default" can pass a device with a weak or absent lock. Choose numeric or stronger.',
        doc: complianceDoc,
        check: (p) => {
            const key = p.platform === 'iOS' ? 'passcodeRequiredType' : 'passwordRequiredType';
            const v = p.raw[key];
            return v === 'deviceDefault' ? `${key} = deviceDefault` : null;
        },
    },
    {
        id: 'comp-inactivity',
        severity: 'medium',
        kind: 'compliance',
        platform: /Windows/,
        title: 'No idle lock, or longer than 15 minutes',
        why: "Microsoft's Windows security baseline sets Machine Inactivity Limit to 900 seconds (15 minutes). A compliance policy with no idle lock, or a longer one, leaves an unattended device unlocked.",
        doc: DOCS.baseline,
        check: (p) => {
            const v = p.raw['passwordMinutesOfInactivityBeforeLock'];
            if (typeof v !== 'number') return 'Minutes of inactivity before lock = not set';
            return v > 15 || v === 0 ? `Minutes of inactivity before lock = ${v}` : null;
        },
    },
    {
        id: 'comp-encryption',
        severity: 'critical',
        kind: 'compliance',
        platform: /Windows/,
        title: 'Disk encryption is not required',
        why: 'Microsoft documents that an unconfigured encryption setting is not evaluated for compliance, so a lost laptop can still report compliant. Require encryption of data storage, and prefer the BitLocker device health attestation check.',
        doc: DOCS.winCompliance,
        check: (p) => {
            const enc = onOff(p, ['storageRequireEncryption']);
            const bl = onOff(p, ['bitLockerEnabled']);
            const encOn = enc?.on === true;
            const blOn = bl?.on === true;
            if (enc && !enc.on && !blOn) return 'Encryption of data storage = not required';
            if (!enc && !blOn) return 'Encryption of data storage = not configured';
            return null;
        },
    },
    {
        id: 'comp-secureboot',
        severity: 'high',
        kind: 'compliance',
        platform: /Windows/,
        title: 'Secure Boot and code integrity are not required',
        why: 'Device health attestation checks whether the device booted to a trusted state. Leaving Secure Boot or code integrity unrequired means tampered boot components do not affect compliance.',
        doc: DOCS.winCompliance,
        check: (p) => {
            const sb = onOff(p, ['secureBootEnabled']);
            const ci = onOff(p, ['codeIntegrityEnabled']);
            if (!sb || !sb.on) return `Secure Boot = ${sb ? 'not required' : 'not configured'}`;
            if (!ci || !ci.on) return `Code integrity = ${ci ? 'not required' : 'not configured'}`;
            return null;
        },
    },
    {
        id: 'comp-jailbreak',
        severity: 'high',
        kind: 'compliance',
        platform: /iOS|Android/,
        title: 'Jailbroken or rooted devices are allowed',
        why: 'Microsoft documents the default as Not configured, which is not evaluated for compliance: a jailbroken or rooted device is not reported non-compliant unless the policy blocks it.',
        doc: complianceDoc,
        check: (p) => {
            const hit = onOff(p, ['securityBlockJailbrokenDevices']);
            if (!hit) return 'Block jailbroken/rooted = not set (defaults to No)';
            return hit.on ? null : 'Block jailbroken/rooted = No';
        },
    },
    {
        id: 'comp-os-version',
        severity: 'medium',
        kind: 'compliance',
        recommendation: true,
        title: 'No minimum OS version',
        why: "This tool's recommendation, not a Microsoft requirement: Microsoft does not say a compliance policy must set a minimum OS version. Without one, a device that has not taken security updates stays compliant.",
        doc: complianceDoc,
        check: (p) => {
            const v = p.raw['osMinimumVersion'];
            return typeof v !== 'string' || v.trim() === '' ? 'Minimum OS version = not set' : null;
        },
    },
    {
        id: 'comp-threat-level',
        severity: 'medium',
        kind: 'compliance',
        platform: /iOS|Android/,
        title: 'Mobile threat defence is not required',
        why: "Microsoft's mobile compliance reference includes a device threat level requirement. Without it, a device with a known malware detection can stay compliant.",
        doc: complianceDoc,
        check: (p) => {
            const enabled = onOff(p, ['deviceThreatProtectionEnabled']);
            const level = p.raw['deviceThreatProtectionRequiredSecurityLevel'];
            if (enabled?.on) return null;
            if (typeof level === 'string' && level !== 'notSet' && level !== 'unavailable') return null;
            return `Device threat protection = ${enabled ? 'off' : 'not configured'}`;
        },
    },
    {
        id: 'comp-simple-password',
        severity: 'medium',
        kind: 'compliance',
        platform: /Windows|iOS/,
        title: 'Simple passwords such as 1234 are allowed',
        why: "Microsoft documents the default as Not configured: users can create simple passwords such as 1234 or 1111. A compliance policy that leaves the block off, or never sets it, accepts them as valid device passwords.",
        doc: complianceDoc,
        check: (p) => {
            const hit = onOff(p, ['passwordBlockSimple', 'passcodeBlockSimple']);
            if (!hit) return 'Block simple passwords = not set (Microsoft documents the default as allowed)';
            return hit.on ? null : 'Block simple passwords = No';
        },
    },
    // ---------------- configuration: Defender Antivirus ----------------
    {
        id: 'def-real-time',
        severity: 'critical',
        kind: 'config',
        platform: /Windows/,
        title: 'Real-time protection is turned off',
        why: 'Microsoft documents real-time protection as the always-on scan for malware, spyware and unwanted software. Turning it off for users leaves the device without it until something else re-enables it.',
        doc: DOCS.antivirus,
        check: (p) => {
            const hit = defenderState(p, 'defenderRealTime');
            return hit && !hit.on ? `${hit.key} = ${hit.value} (protection off)` : null;
        },
    },
    {
        id: 'def-cloud',
        severity: 'high',
        kind: 'config',
        platform: /Windows/,
        title: 'Cloud-delivered protection is turned off',
        why: 'Cloud protection sends file and behaviour signals to Microsoft and returns verdicts within seconds. With it off, new malware waits for the next signature update.',
        doc: DOCS.antivirus,
        check: (p) => {
            const hit = defenderState(p, 'defenderCloud');
            return hit && !hit.on ? `${hit.key} = ${hit.value} (protection off)` : null;
        },
    },
    {
        id: 'def-behavior',
        severity: 'high',
        kind: 'config',
        platform: /Windows/,
        title: 'Behaviour monitoring is turned off',
        why: 'Behaviour monitoring watches what running programs do, which is how fileless and script-based attacks are caught. Microsoft enables it by default; a policy can switch it off.',
        doc: DOCS.antivirus,
        check: (p) => {
            const hit = defenderState(p, 'defenderBehavior');
            return hit && !hit.on ? `${hit.key} = ${hit.value} (protection off)` : null;
        },
    },
    {
        id: 'def-archive',
        severity: 'medium',
        kind: 'config',
        platform: /Windows/,
        title: 'Archive files are not scanned',
        why: "ZIP and CAB archives are a common delivery route for malware. Microsoft's antivirus reference notes that with archive scanning off, archives are not scanned.",
        doc: DOCS.antivirus,
        check: (p) => {
            const hit = defenderState(p, 'defenderArchive');
            return hit && !hit.on ? `${hit.key} = ${hit.value} (protection off)` : null;
        },
    },
    {
        id: 'def-pua',
        severity: 'medium',
        kind: 'config',
        platform: /Windows/,
        title: 'Potentially unwanted applications are not blocked',
        why: 'Microsoft documents PUA protection as off by default. Leaving it off lets bundled adware and toolbars install on managed devices, and audit mode only records what it would have blocked.',
        doc: DOCS.antivirus,
        check: (p) => {
            const hit = firstSet(p, SETTING_KEYS.defenderPua);
            if (!hit) return null;
            const state = enumState(hit.value);
            if (state === 'off') return `${hit.key} = ${hit.value}`;
            if (state === 'audit') return `${hit.key} = ${hit.value} (audit only)`;
            return null;
        },
    },
    {
        id: 'def-asr',
        severity: 'high',
        kind: 'config',
        platform: /Windows/,
        title: 'Attack surface reduction rules are set to audit or off',
        why: 'ASR rules block the behaviours most ransomware and credential theft rely on, such as Office macros spawning processes. A rule left in audit mode records what it would have blocked but blocks nothing. Microsoft publishes the rule reference and the recommended block rules.',
        doc: DOCS.asr,
        check: (p) => {
            const rules = asrRules(p);
            const loose = rules.filter((r) => {
                const state = enumState(r.mode);
                return state === 'audit' || state === 'off';
            });
            if (!loose.length) return null;
            const modes = [...new Set(loose.map((r) => enumState(r.mode)))].join(', ');
            return `${loose.length} of ${rules.length} ASR ${rules.length === 1 ? 'rule is' : 'rules are'} not set to block (${modes})`;
        },
    },
    {
        id: 'def-network-protection',
        severity: 'medium',
        kind: 'config',
        platform: /Windows/,
        title: 'Network protection is off or only auditing',
        why: 'Network protection blocks access to phishing and exploit-hosting sites from any app, including third-party browsers. Microsoft documents it as a setting an admin can disable, and audit mode does not block.',
        doc: DOCS.antivirus,
        check: (p) => {
            const hit = firstSet(p, SETTING_KEYS.defenderNetwork);
            if (!hit) return null;
            const state = enumState(hit.value);
            if (state === 'off') return `${hit.key} = ${hit.value}`;
            if (state === 'audit') return `${hit.key} = ${hit.value} (audit only)`;
            return null;
        },
    },
    // ---------------- configuration: BitLocker / firewall / SmartScreen ----------------
    {
        id: 'bl-not-required',
        severity: 'critical',
        kind: 'config',
        platform: /Windows/,
        title: 'BitLocker is not required on the device',
        why: 'Microsoft documents BitLocker as the control that protects data on a lost or stolen device. A disk encryption policy with device encryption switched off leaves the drive readable if the device is removed from the machine.',
        doc: DOCS.bitlocker,
        check: (p) => {
            const hit = onOff(p, SETTING_KEYS.bitLockerDevice);
            return hit && !hit.on ? `${hit.key} = No` : null;
        },
    },
    {
        id: 'bl-startup-auth',
        severity: 'high',
        kind: 'config',
        platform: /Windows/,
        title: 'BitLocker starts without TPM authentication',
        why: 'System drive startup authentication is what stops a disk taken from one machine booting in another. The export carries it as System drive startup authentication, and this tool flags it when it is off. The finer TPM startup controls are not in what this tool reads, so check those in the policy itself.',
        doc: DOCS.bitlocker,
        check: (p) => {
            const systemDrive = asObj(p.raw['bitLockerSystemDrivePolicy']);
            if (systemDrive && systemDrive['startupAuthenticationRequired'] === false) {
                return 'bitLockerSystemDrivePolicy.startupAuthenticationRequired = No';
            }
            const hit = onOff(p, ['device_vendor_msft_bitlocker_systemdrivesrequirestartupauthentication']);
            return hit && !hit.on ? `${hit.key} = Disabled` : null;
        },
    },
    {
        id: 'fw-off',
        severity: 'high',
        kind: 'config',
        platform: /Windows/,
        title: 'A firewall profile is turned off',
        why: 'Microsoft documents firewall profile settings per network type. A profile with the firewall off leaves that network type unprotected even when the other profiles are on.',
        doc: DOCS.firewall,
        check: (p) => {
            const hits: string[] = [];
            for (const profile of FIREWALL_PROFILES) {
                const block = asObj(p.raw[profile.property]);
                const state = block?.['firewallEnabled'];
                if (state === 'blocked' || state === false) hits.push(`${profile.property}.firewallEnabled = blocked`);
                const stored = p.settings[profile.enabled];
                if (stored !== undefined && ['false', '0', 'disabled'].includes(stored.trim().toLowerCase())) {
                    hits.push(`${profile.enabled} = ${stored}`);
                }
            }
            return hits.length ? hits.join('; ') : null;
        },
    },
    {
        id: 'fw-inbound',
        severity: 'medium',
        kind: 'config',
        platform: /Windows/,
        title: 'Inbound connections that match no rule are allowed',
        why: "Microsoft's firewall reference treats the block rule as the default action evaluated at the end of the list. Allowing unmatched inbound connections widens what a compromised process can reach.",
        doc: DOCS.firewall,
        check: (p) => {
            const hits: string[] = [];
            for (const profile of FIREWALL_PROFILES) {
                const block = asObj(p.raw[profile.property]);
                if (block?.['inboundConnectionsRequired'] === true) {
                    hits.push(`${profile.property}.inboundConnectionsRequired = true (all inbound allowed)`);
                }
                const stored = p.settings[profile.inbound];
                if (stored !== undefined && ['0', 'allow'].includes(stored.trim().toLowerCase())) {
                    hits.push(`${profile.inbound} = ${stored} (allow)`);
                }
            }
            return hits.length ? hits.join('; ') : null;
        },
    },
    {
        id: 'smartscreen-off',
        severity: 'medium',
        kind: 'config',
        platform: /Windows/,
        title: 'SmartScreen is turned off or can be overridden',
        why: 'Microsoft documents SmartScreen settings for apps and files. With it off, or with the override allowed, users can run a file SmartScreen would have blocked.',
        doc: DOCS.smartscreen,
        check: (p) => {
            const shell = onOff(p, SETTING_KEYS.smartScreenShell);
            if (shell && !shell.on) return `${shell.key} = ${shell.value} (SmartScreen off)`;
            const override = onOff(p, SETTING_KEYS.smartScreenOverride);
            if (override && !override.on) return `${override.key} = ${override.value} (users can run the file anyway)`;
            return null;
        },
    },
    // ---------------- configuration: Android encryption ----------------
    {
        id: 'mobile-encryption',
        severity: 'high',
        kind: 'any',
        platform: /Android/,
        title: 'Storage encryption is switched off',
        why: 'Microsoft documents storage encryption for Android device administrator, on the compliance policy and on the device restrictions profile. Android Enterprise (work profile and device owner) devices enforce encryption themselves, so Microsoft tells admins they do not have to configure it there and this tool does not flag them.',
        doc: (p) => (p.kind === 'compliance' ? DOCS.androidAdminCompliance : DOCS.androidRestrictions),
        check: (p) => {
            // only the device administrator policies carry a meaningful setting:
            // Android Enterprise enforces encryption whatever this value says
            const type = String(p.raw['@odata.type'] ?? '').toLowerCase();
            if (!ANDROID_DEVICE_ADMIN.has(type)) return null;
            const hit = onOff(p, SETTING_KEYS.storageEncryption);
            return hit && !hit.on ? `${hit.key} = No` : null;
        },
    },
    // ---------------- any policy ----------------
    {
        id: 'not-assigned',
        severity: 'high',
        kind: 'any',
        title: 'Policy is not assigned to anyone',
        why: 'Microsoft documents that a policy only reaches users and devices once it is assigned to a group. An unassigned policy changes nothing on any device.',
        doc: DOCS.assign,
        check: (p) => (p.assigned === false ? 'Assignments = none' : null),
    },
];

export function evaluate(policy: PolicyView): Finding[] {
    const out: Finding[] = [];
    // an endpoint security policy is listed and never judged: this tool does not read it
    if (policy.kind === 'intent') return out;
    for (const rule of RULES) {
        // Settings Catalog policies carry the same Windows settings, keyed by definition ID,
        // so the configuration rules apply to them too.
        const kindMatches =
            rule.kind === 'any' || rule.kind === policy.kind || (rule.kind === 'config' && policy.kind === 'settingsCatalog');
        if (!kindMatches) continue;
        if (rule.platform && !rule.platform.test(policy.platform)) continue;
        const seen = rule.check(policy);
        if (seen) {
            out.push({
                ruleId: rule.id,
                severity: rule.severity,
                title: rule.title,
                seen,
                why: rule.why,
                doc: typeof rule.doc === 'function' ? rule.doc(policy) : rule.doc,
                policyName: policy.name,
                platform: policy.platform,
                recommendation: rule.recommendation,
            });
        }
    }
    return out;
}

/** protections that are missing from the whole export */
export type Gap = {
    id: string;
    severity: Severity;
    title: string;
    why: string;
    doc: Doc;
    /** the tool's recommendation rather than something Microsoft requires */
    recommendation?: boolean;
    /** rule ids that, when they fire, say the same thing with a policy named */
    coveredBy?: string[];
};

/** does any policy in the export set one of these settings? */
const anySet = (policies: PolicyView[], keys: string[]) =>
    policies.some((p) => keys.some((key) => readSetting(p, key) !== null));

/** does any policy carry a Settings Catalog setting whose definition ID contains this? */
const anyCatalogKey = (policies: PolicyView[], pattern: RegExp) =>
    policies.some((p) => Object.keys(p.settings).some((key) => pattern.test(key)));

/** does any policy in the export turn one of these settings on? */
const anyOn = (policies: PolicyView[], keys: string[]) =>
    policies.some((p) => onOff(p, keys)?.on === true);

/** does any policy turn this Defender setting on, in either spelling? */
const anyDefenderOn = (policies: PolicyView[], name: keyof typeof SETTING_KEYS) =>
    policies.some((p) => defenderState(p, name)?.on === true);

/**
 * Does the policy configure a firewall profile? A configuration profile carries the
 * profile as a nested object (firewallProfileDomain.firewallEnabled and the rest);
 * a Settings Catalog policy carries the same settings as definition IDs.
 */
const setsFirewall = (p: PolicyView) =>
    FIREWALL_PROFILES.some(
        (profile) =>
            asObj(p.raw[profile.property]) !== null ||
            p.settings[profile.enabled] !== undefined ||
            p.settings[profile.inbound] !== undefined,
    );

/**
 * Does this policy turn PUA protection on? Microsoft documents the default as off,
 * so the absence check below looks for a policy that sets it to block, not merely one
 * that mentions it.
 */
const turnsOnPua = (p: PolicyView): boolean => {
    const hit = firstSet(p, SETTING_KEYS.defenderPua);
    return hit ? enumState(hit.value) === 'on' : false;
};

/**
 * Does this policy turn SmartScreen on? Read with the same keys the rule reads, so a
 * policy that turns it off (the Administrative Templates policy set to Disabled, for
 * one) never counts as evidence that SmartScreen is protected in this export.
 */
const turnsOnSmartScreen = (p: PolicyView): boolean => {
    const shell = onOff(p, SETTING_KEYS.smartScreenShell);
    if (shell) return shell.on;
    // blocking the override only makes sense with SmartScreen on, and Windows turns
    // SmartScreen on when the policy is not configured at all
    const override = onOff(p, SETTING_KEYS.smartScreenOverride);
    return override ? override.on : false;
};

/**
 * Protections the export does not show at all.
 *
 * Every check reads Settings Catalog policies as well as configuration and
 * compliance policies, because the same protection can arrive in either shape.
 * A check that cannot run says so: when a policy in the export could not be read
 * (an endpoint security policy, a policy that arrived without its settings) or the
 * file is one page of a paged response, the check names that and what it did not
 * check instead of claiming the protection is missing.
 */
/**
 * What can stop a check from running. Each absence check accepts only the blockers
 * that could actually have satisfied it: an endpoint security policy can hold
 * BitLocker, the firewall or ASR rules, but it cannot create an update ring or set
 * a compliance password rule, so those checks still run and still report.
 */
export type BlockerKind = 'endpoint-security' | 'unreadable-policy' | 'failed-file' | 'paged';

export type GapBlocker = { kind: BlockerKind; label: string };

export type GapOptions = { paged?: boolean; failedFiles?: string[]; findings?: Finding[] };

/**
 * Which checks an endpoint security policy can block, and why the rest cannot.
 * Microsoft's endpoint security policy types are account protection (including
 * Windows LAPS and local user group membership), antivirus, App Control for
 * Business, attack surface reduction, disk encryption, endpoint detection and
 * response, and firewall. A check accepts an endpoint security policy as a blocker
 * only when one of those types can hold the setting it looks for:
 *
 *   encryption      yes, disk encryption (BitLocker, Personal Data Encryption)
 *   antivirus       yes, Microsoft Defender Antivirus
 *   attack surface  yes, attack surface reduction rules
 *   firewall        yes, Windows Firewall and Windows Firewall rules
 *   local admin     yes, account protection: Windows LAPS and local user group membership
 *   compliance      no, an endpoint security policy is not a compliance policy
 *   password        no, the password rule lives in compliance policies
 *   update ring     no, update rings are device configuration policies
 *   SmartScreen     no, it is not a setting in any endpoint security profile
 *
 * The accept lists in findGaps below are the one place to change if Microsoft adds a
 * policy type.
 */


export function gapBlockers(policies: PolicyView[], options: GapOptions = {}): GapBlocker[] {
    const out: GapBlocker[] = [];
    // a policy with no platform of its own could be a Windows one
    const windowsRelevant = (p: PolicyView) => p.platform === 'Windows' || p.platform === 'Other';

    const intents = policies.filter((p) => p.kind === 'intent' && windowsRelevant(p));
    if (intents.length) {
        const names = intents.map((p) => `"${p.name}"`).join(', ');
        out.push({
            kind: 'endpoint-security',
            label:
                intents.length === 1
                    ? `the endpoint security policy ${names} is not read by this tool`
                    : `${intents.length} endpoint security policies (${names}) are not read by this tool`,
        });
    }

    const withoutSettings = policies.filter((p) => p.missingSettings && windowsRelevant(p));
    if (withoutSettings.length) {
        const names = withoutSettings.map((p) => `"${p.name}"`).join(', ');
        out.push({
            kind: 'unreadable-policy',
            label:
                withoutSettings.length === 1
                    ? `the policy ${names} arrived without the settings it declares`
                    : `${withoutSettings.length} policies (${names}) arrived without the settings they declare`,
        });
    }

    const failed = options.failedFiles ?? [];
    if (failed.length) {
        out.push({
            kind: 'failed-file',
            label:
                failed.length === 1
                    ? `the file "${failed[0]}" could not be read`
                    : `${failed.length} files (${failed.join(', ')}) could not be read`,
        });
    }

    if (options.paged) out.push({ kind: 'paged', label: 'the file is one page of a paged Graph response' });
    return out;
}

/** a blocker label starts a sentence here, so give it a capital */
const sentence = (text: string) => `${text.charAt(0).toUpperCase()}${text.slice(1)}`;

export function findGaps(policies: PolicyView[], options: GapOptions = {}): Gap[] {
    const gaps: Gap[] = [];
    const win = policies.filter((p) => /Windows/.test(p.platform));
    const blockers = gapBlockers(policies, options);
    // a rule that already named the policy turning this protection off says more than
    // the gap would, and counting both would count one problem twice
    const fired = new Set((options.findings ?? []).map((f) => f.ruleId));

    /**
     * Records a protection the export does not show, or says why the check could not
     * run. A blocker is named with the policy or file it came from, so the reader can
     * see what stopped it and what was therefore not checked.
     */
    const absence = (gap: Gap, what: string, accepts: BlockerKind[]): void => {
        if (gap.coveredBy?.some((id) => fired.has(id))) return;
        const hit = blockers.filter((b) => accepts.includes(b.kind));
        if (hit.length) {
            gaps.push({
                id: `gap-skipped-${gap.id}`,
                severity: 'info',
                title: `Could not check ${what}`,
                why: `${sentence(hit.map((b) => b.label).join('; '))}. This tool cannot tell whether the export covers ${what}, so the check was skipped rather than reported as missing.`,
                doc: gap.doc,
            });
            return;
        }
        gaps.push(gap);
    };

    if (!policies.some((p) => p.kind === 'compliance')) {
        absence(
            {
                id: 'gap-no-compliance',
                severity: 'critical',
                title: 'No compliance policy in this export',
                why: 'Compliance policies are what Conditional Access can require. Without one, sign-in rules have nothing to check.',
                doc: DOCS.winCompliance,
            },
            'a compliance policy',
            ['failed-file', 'paged'],
        );
    }

    // The Windows checks run when the export could hold a Windows policy this tool
    // cannot see into, not only when a readable Windows policy arrived. A drop of
    // endpoint security policies, or of a file that failed, must not make the page
    // silent about encryption.
    const windowsInPlay = win.length > 0 || blockers.length > 0;

    if (windowsInPlay) {
        if (!anyOn(win, [...SETTING_KEYS.bitLockerDevice, 'storageRequireEncryption', 'bitLockerEnabled'])) {
            absence(
                {
                    id: 'gap-no-encryption',
                    severity: 'critical',
                    coveredBy: ['comp-encryption'],
                    title: 'Nothing in this export requires disk encryption',
                    why: 'No policy in the file turns on or requires BitLocker, so a stolen Windows device is not protected by these policies.',
                    doc: DOCS.bitlocker,
                },
                'disk encryption',
                ['endpoint-security', 'unreadable-policy', 'failed-file', 'paged'],
            );
        }
        // a Windows compliance policy can require antivirus and real-time protection
        // with its own fields (defenderEnabled, rtpEnabled, antivirusRequired)
        if (!anyDefenderOn(win, 'defenderRealTime') && !anyOn(win, ['rtpEnabled', 'defenderEnabled', 'antivirusRequired'])) {
            absence(
                {
                    id: 'gap-no-av',
                    severity: 'high',
                    coveredBy: ['def-real-time'],
                    title: 'Nothing here enforces real-time antivirus protection',
                    why: 'Microsoft Defender Antivirus is on by default on Windows, so these devices are not necessarily unprotected. Nothing in this export keeps it on, and a user can turn it off.',
                    doc: DOCS.antivirus,
                },
                'real-time antivirus protection',
                ['endpoint-security', 'unreadable-policy', 'failed-file', 'paged'],
            );
        }
        // Microsoft documents PUA protection as off by default, so silence here is a
        // gap rather than a default: nothing blocks bundled adware and toolbars
        if (!win.some(turnsOnPua)) {
            absence(
                {
                    id: 'gap-no-pua',
                    severity: 'medium',
                    coveredBy: ['def-pua'],
                    title: 'Nothing here turns on potentially unwanted application protection',
                    why: 'Microsoft documents PUA protection as off by default, so bundled adware and toolbars install unless a policy turns it on. Audit mode only records what it would have blocked.',
                    doc: DOCS.antivirus,
                },
                'potentially unwanted application protection',
                ['endpoint-security', 'unreadable-policy', 'failed-file', 'paged'],
            );
        }
        if (!win.some((p) => asrRules(p).length > 0)) {
            absence(
                {
                    id: 'gap-no-asr',
                    severity: 'high',
                    coveredBy: ['def-asr'],
                    title: 'No attack surface reduction rules in this export',
                    why: 'ASR rules are the block list for the behaviours ransomware and credential theft use most. Microsoft publishes a recommended set.',
                    doc: DOCS.asr,
                },
                'attack surface reduction rules',
                ['endpoint-security', 'unreadable-policy', 'failed-file', 'paged'],
            );
        }
        if (!win.some(setsFirewall) && !anyCatalogKey(win, /firewall_mdmstore_/)) {
            absence(
                {
                    id: 'gap-no-firewall',
                    severity: 'medium',
                    coveredBy: ['fw-off'],
                    title: 'Nothing here configures the Windows firewall',
                    why: 'The Windows firewall is on by default, so this is not a device left open. Nothing in this export sets the profile state, so it follows whatever the image shipped with and whatever the user changes.',
                    doc: DOCS.firewall,
                },
                'firewall configuration',
                ['endpoint-security', 'unreadable-policy', 'failed-file', 'paged'],
            );
        }
        // the same reader the rule uses: a policy that turns SmartScreen off is not
        // evidence that SmartScreen is protected here
        if (!win.some(turnsOnSmartScreen)) {
            absence(
                {
                    id: 'gap-no-smartscreen',
                    severity: 'medium',
                    coveredBy: ['smartscreen-off'],
                    title: 'Nothing here keeps SmartScreen on',
                    why: 'Windows enables SmartScreen by default, but a policy or the user can turn it off. Nothing in this export sets it, so whether it runs is left to the image and to the user.',
                    doc: DOCS.smartscreen,
                },
                'SmartScreen',
                ['unreadable-policy', 'failed-file', 'paged'],
            );
        }
        if (
            !win.some(
                (p) =>
                    /windowsUpdateForBusiness/i.test(String(p.raw['@odata.type'] ?? '')) ||
                    Object.keys(p.raw).some((k) => /updateRing|qualityUpdateDeferral|featureUpdateDeferral/i.test(k)) ||
                    Object.keys(p.settings).some((k) => /device_vendor_msft_policy_config_update_/i.test(k)),
            )
        ) {
            absence(
                {
                    id: 'gap-no-update-ring',
                    severity: 'medium',
                    recommendation: true,
                    title: 'No Windows update ring in this export',
                    why: "This tool's recommendation, not a Microsoft requirement: a tenant can patch without a named update ring. With none here, deadline and deferral settings come from the tenant default, and nothing in this export puts devices on a patching schedule.",
                    doc: DOCS.updateRings,
                },
                'a Windows update ring',
                ['unreadable-policy', 'failed-file', 'paged'],
            );
        }
        if (
            !win.some(
                (p) =>
                    Object.keys(p.raw).some((k) => /localUserGroup|LocalUsersAndGroups|localAdminPassword|Laps/i.test(k)) ||
                    Object.keys(p.settings).some((k) => /localusersandgroups|laps_policies|localadministrator/i.test(k)),
            )
        ) {
            absence(
                {
                    id: 'gap-no-local-admin',
                    severity: 'high',
                    title: 'Nothing limits who is a local administrator',
                    why: 'Anyone who can add themselves to the local Administrators group can undo the protections above. Microsoft provides Local user group membership and Windows LAPS for this.',
                    doc: DOCS.accountProtection,
                },
                'a local administrator limit',
                ['endpoint-security', 'unreadable-policy', 'failed-file', 'paged'],
            );
        }
    }

    if (
        policies.length &&
        !policies.some((p) => p.kind === 'compliance' && (onOff(p, ['passwordRequired'])?.on || onOff(p, ['passcodeRequired'])?.on))
    ) {
        absence(
            {
                id: 'gap-no-password',
                severity: 'high',
                title: 'No compliance policy requires a device password',
                why: 'No policy in this file makes a device without a lock screen non-compliant.',
                doc: DOCS.winCompliance,
            },
            'a compliance policy that requires a device password',
            ['failed-file', 'paged'],
        );
    }
    return gaps;
}
