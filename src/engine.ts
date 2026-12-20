import { PolicyView, Kind } from './rules';

export type Entry = { kind: 'catalog' | 'property'; key: string; value: string };

/**
 * Real exports are not always UTF-8: PowerShell's Out-File and IntuneManagement
 * write UTF-16LE with a BOM. Decode by the bytes, not by assumption.
 */
export function decodeBytes(bytes: Uint8Array): string {
    const b = bytes;
    if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) return new TextDecoder('utf-16le').decode(b.subarray(2));
    if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) return new TextDecoder('utf-16be').decode(b.subarray(2));
    if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return new TextDecoder('utf-8').decode(b.subarray(3));
    // no BOM: UTF-16 without one leaves zero bytes in every other position
    const head = b.subarray(0, 64);
    let zerosEven = 0;
    let zerosOdd = 0;
    for (let i = 0; i < head.length; i += 1) {
        if (head[i] !== 0) continue;
        if (i % 2 === 0) zerosEven += 1;
        else zerosOdd += 1;
    }
    if (zerosOdd > head.length / 4 && zerosEven === 0) return new TextDecoder('utf-16le').decode(b);
    if (zerosEven > head.length / 4 && zerosOdd === 0) return new TextDecoder('utf-16be').decode(b);
    return new TextDecoder('utf-8').decode(b);
}

export async function fileText(file: File): Promise<string> {
    return decodeBytes(new Uint8Array(await file.arrayBuffer()));
}

/** what happened to one dropped file, so a failure is never invisible */
export type FileResult = {
    name: string;
    policies: number;
    /** the file carries @odata.nextLink: it is one page of a paged response */
    paged: boolean;
    /** objects below this tool's walk limit, if any */
    tooDeep: number;
    error: string | null;
};

export type Parsed = {
    policies: PolicyView[];
    ignored: number;
    errors: string[];
    files: FileResult[];
    /** any dropped file was one page of a paged response */
    paged: boolean;
};

const COMPLIANCE_HINTS = [
    'passwordRequired',
    'passcodeRequired',
    'bitLockerEnabled',
    'secureBootEnabled',
    'storageRequireEncryption',
    'securityBlockJailbrokenDevices',
    'deviceThreatProtectionEnabled',
    'osMinimumVersion',
];

const CONFIG_HINTS = [
    'defenderAllowRealTimeMonitoring',
    'defenderAllowCloudProtection',
    'defenderAllowBehaviorMonitoring',
    'bitLockerEncryptDevice',
    'firewallProfileDomain',
    'firewallProfilePrivate',
    'smartScreenEnableInShell',
    'passwordMinutesOfInactivityBeforeScreenTimeout',
];

function platformOf(type: string, raw: Record<string, unknown>): string {
    const t = type.toLowerCase();
    if (t.includes('windows10') || t.includes('windows81') || t.includes('windowsphone')) return 'Windows';
    if (t.includes('ios')) return 'iOS';
    if (t.includes('androidwork') || t.includes('androidenterprise') || t.includes('androiddeviceadministrator') || t.includes('aosp')) return 'Android';
    if (t.includes('android')) return 'Android';
    if (t.includes('macos') || t.includes('mac')) return 'macOS';
    const p = typeof raw['platforms'] === 'string' ? (raw['platforms'] as string).toLowerCase() : '';
    if (p.includes('windows')) return 'Windows';
    if (p.includes('ios')) return 'iOS';
    if (p.includes('android')) return 'Android';
    if (p.includes('mac')) return 'macOS';
    if (p.includes('linux')) return 'Linux';
    return 'Other';
}

/**
 * An endpoint security policy (deviceManagementIntent) carries no platform field, so
 * read it from the settings it holds. Definition IDs arrive in more than one shape:
 * `device_vendor_msft_...` from the Settings Catalog, and
 * `deviceConfiguration--windows10EndpointProtectionConfiguration_...` from the
 * configuration templates the endpoint security policies are built on. Anything that
 * cannot be told apart stays "Other", and the page says so rather than guessing.
 */
function intentPlatform(raw: Record<string, unknown>): string {
    const settings = Array.isArray(raw['settings']) ? (raw['settings'] as unknown[]) : [];
    for (const setting of settings) {
        const definition = asObj(setting)?.['definitionId'];
        if (typeof definition !== 'string') continue;
        const id = definition.toLowerCase();
        if (id.startsWith('device_vendor_msft') || id.includes('windows')) return 'Windows';
        if (id.startsWith('com.apple') || id.includes('macos') || id.includes('filevault')) return 'macOS';
        if (id.includes('android')) return 'Android';
        if (id.includes('ios')) return 'iOS';
    }
    return 'Other';
}

function kindOf(type: string, raw: Record<string, unknown>): Kind | null {
    const t = type.toLowerCase();
    if (t.includes('compliancepolicy')) return 'compliance';
    if (t.includes('devicemanagementconfigurationpolicy')) return 'settingsCatalog';
    if (Array.isArray(raw['settings']) && (raw['settings'] as unknown[]).some((s) => s && typeof s === 'object' && 'settingInstance' in (s as object))) return 'settingsCatalog';
    // a Settings Catalog policy that arrived without its settings still carries these markers
    if (typeof raw['settingCount'] === 'number' || (typeof raw['platforms'] === 'string' && typeof raw['technologies'] === 'string')) return 'settingsCatalog';
    if (t.includes('configuration')) return 'config';
    const keys = Object.keys(raw);
    const comp = COMPLIANCE_HINTS.filter((k) => keys.includes(k)).length;
    const conf = CONFIG_HINTS.filter((k) => keys.includes(k)).length;
    if (comp > 0 && comp >= conf) return 'compliance';
    if (conf > 0) return 'config';
    return null;
}

const asObj = (v: unknown): Record<string, unknown> | null =>
    v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;

/**
 * Graph returns choice values as "<settingDefinitionId>_<option>", e.g.
 * "device_vendor_msft_policy_config_defender_allowrealtimemonitoring_1". Keep only
 * the option part ("1", "0", "block", "enabled"...) so the rules can read it.
 */
function choiceOption(definitionId: string, value: string): string {
    const prefix = `${definitionId}_`;
    return value.toLowerCase().startsWith(prefix.toLowerCase()) ? value.slice(prefix.length) : value;
}

/** how deep a setting instance chain may go before the rest is counted as too deep */
const MAX_SETTING_DEPTH = 50;

/** counts objects the readers stopped at, so the file row can say how many */
type DepthCounter = { tooDeep: number };

/**
 * Objects inside a subtree the readers refused to walk. Counted so the file row
 * reports how much was dropped, not how many chains were cut: a chain 1,500 deep
 * drops 1,449 objects, and saying "1" would hide that.
 */
function countObjects(root: unknown): number {
    let count = 0;
    const stack: unknown[] = [root];
    while (stack.length) {
        const node = stack.pop();
        if (node === null || node === undefined) continue;
        if (Array.isArray(node)) {
            for (const item of node) stack.push(item);
            continue;
        }
        if (typeof node !== 'object') continue;
        count += 1;
        for (const value of Object.values(node as Record<string, unknown>)) {
            if (value && typeof value === 'object') stack.push(value);
        }
    }
    return count;
}

/**
 * A setting instance holds its value in one of four shapes: a single value, a
 * choice, a list of simple values, or a collection whose items carry child
 * instances. Children can also sit on the instance itself, inside
 * choiceSettingValue, or inside any collection item.
 *
 * A child chain is recursive, so it is bounded: a malformed or hostile export can
 * nest children thousands deep and blow the call stack.
 */
function flattenSetting(instance: unknown, out: Record<string, string>, depth: number, counter: DepthCounter) {
    const node = asObj(instance);
    if (!node) return;
    if (depth > MAX_SETTING_DEPTH) {
        counter.tooDeep += countObjects(node);
        return;
    }

    const walkAll = (list: unknown) => {
        if (Array.isArray(list)) list.forEach((c) => flattenSetting(c, out, depth + 1, counter));
    };

    const id = node['settingDefinitionId'];
    const simple = asObj(node['simpleSettingValue']);
    const choice = asObj(node['choiceSettingValue']);
    const simpleList = Array.isArray(node['simpleSettingCollectionValue']) ? node['simpleSettingCollectionValue'] : null;
    const groupItems = Array.isArray(node['groupSettingCollectionValue']) ? node['groupSettingCollectionValue'] : null;
    const choiceItems = Array.isArray(node['choiceSettingCollectionValue']) ? node['choiceSettingCollectionValue'] : null;

    let recorded = false;
    if (typeof id === 'string') {
        if (simple && simple['value'] !== undefined) {
            out[id] = String(simple['value']);
            recorded = true;
        } else if (choice && choice['value'] !== undefined) {
            out[id] = choiceOption(id, String(choice['value']));
            recorded = true;
        } else if (simpleList && simpleList.length) {
            // a list of plain values: a Defender exclusion list, a set of allowed URLs
            const values = simpleList
                .map((item) => {
                    const o = asObj(item);
                    const value = o && o['value'] !== undefined ? o['value'] : item;
                    return value === undefined || value === null ? '' : String(value);
                })
                .filter((value) => value !== '');
            if (values.length) {
                out[id] = values.join(', ');
                recorded = true;
            }
        }
    }

    walkAll(node['children']);
    if (choice) walkAll(choice['children']);
    if (simple) walkAll(simple['children']);

    for (const items of [groupItems, choiceItems]) {
        if (!items) continue;
        for (const item of items) {
            const o = asObj(item);
            if (o) walkAll(o['children']);
        }
    }

    // A setting this tool has no reader for is still a setting the policy carries:
    // record its ID so the policy is not mistaken for one that arrived without settings.
    if (typeof id === 'string' && !recorded) {
        const nested =
            (Array.isArray(node['children']) && node['children'].length > 0) ||
            (groupItems !== null && groupItems.length > 0) ||
            (choiceItems !== null && choiceItems.length > 0);
        if (!nested && out[id] === undefined) out[id] = '(no value shown)';
    }
}

const META_KEYS = new Set([
    'id', 'displayName', 'name', 'description', 'createdDateTime', 'lastModifiedDateTime', 'version',
    'assignments', 'roleScopeTagIds', 'isAssigned', 'settingCount', 'platforms', 'technologies',
    'priorityMetaData', 'templateReference', 'creationSource', 'settings', '@odata.type', '@odata.context', '@odata.etag',
]);

/** flattens the policy's own properties into readable entries, one level deep */
function propertyEntries(raw: Record<string, unknown>): Entry[] {
    const out: Entry[] = [];
    for (const [key, value] of Object.entries(raw)) {
        // '@odata.*' and '#microsoft.graph.*' are OData metadata and action bindings,
        // not settings: a policy export lists assign, reorder and the like as keys.
        if (META_KEYS.has(key) || key.startsWith('@') || key.startsWith('#') || key.includes('@odata')) continue;
        if (value === null || value === undefined) continue;
        if (Array.isArray(value)) {
            out.push({ kind: 'property', key, value: value.length ? `[${value.length} entries]` : '[empty]' });
            continue;
        }
        if (typeof value === 'object') {
            for (const [sub, inner] of Object.entries(value as Record<string, unknown>)) {
                if (inner === null || inner === undefined || typeof inner === 'object') continue;
                out.push({ kind: 'property', key: `${key}.${sub}`, value: String(inner) });
            }
            continue;
        }
        out.push({ kind: 'property', key, value: String(value) });
    }
    return out;
}

function toPolicy(obj: Record<string, unknown>, counter: DepthCounter): PolicyView | null {
    const type = typeof obj['@odata.type'] === 'string' ? (obj['@odata.type'] as string) : '';
    const name = (typeof obj['displayName'] === 'string' && obj['displayName']) || (typeof obj['name'] === 'string' && obj['name']) || '';
    if (!name) return null;
    // an endpoint security policy (deviceManagementIntent): listed, never judged
    const isIntent = type.toLowerCase().endsWith('devicemanagementintent');
    const kind = isIntent ? ('intent' as const) : kindOf(type, obj);
    if (!kind) return null;

    const settings: Record<string, string> = {};
    let instances = 0;
    if (Array.isArray(obj['settings'])) {
        for (const s of obj['settings'] as unknown[]) {
            if (s && typeof s === 'object' && 'settingInstance' in (s as object)) {
                instances += 1;
                flattenSetting((s as Record<string, unknown>)['settingInstance'], settings, 0, counter);
            }
        }
    }

    // Graph returns assignments only when they were asked for, and the export tools
    // write "assignments": [] with a navigation link whether or not anything is
    // assigned. Only the policy's own isAssigned flag can say nobody has it.
    const assigned = typeof obj['isAssigned'] === 'boolean' ? (obj['isAssigned'] as boolean) : null;

    const entries: Entry[] = [
        ...propertyEntries(obj),
        ...Object.entries(settings).map(([key, value]): Entry => ({ kind: 'catalog', key, value })),
    ];

    return {
        id: typeof obj['id'] === 'string' ? (obj['id'] as string) : name,
        name: String(name),
        kind,
        platform: isIntent ? intentPlatform(obj) : platformOf(type, obj),
        raw: obj,
        settings,
        entries,
        // 'arrived without its settings' is about the export, not about the policy: a policy
        // that declares settings and carries none was exported incomplete, while one that
        // declares none simply has none
        missingSettings:
            kind === 'settingsCatalog' &&
            instances === 0 &&
            (typeof obj['settingCount'] !== 'number' || (obj['settingCount'] as number) > 0),
        emptySettings: kind === 'settingsCatalog' && instances === 0 && obj['settingCount'] === 0,
        unreadReason: isIntent ? 'an endpoint security policy, which this tool does not read' : null,
        assigned,
    };
}

/** dedupe by policy id (falling back to the name when there is no id), not by name */
const policyKey = (p: PolicyView) => `${p.kind}|${p.platform}|${p.id}`;

/** how deep the walk goes before it stops looking for policies */
const MAX_DEPTH = 24;

/** Walks any JSON shape an export tool produces and pulls out policy objects. */
export function parseExport(text: string, name = 'export.json'): Parsed {
    const errors: string[] = [];
    let data: unknown;
    try {
        data = JSON.parse(text.replace(/^\uFEFF/, ''));
    } catch {
        return {
            policies: [],
            ignored: 0,
            errors: ['That file is not valid JSON.'],
            paged: false,
            files: [{ name, policies: 0, paged: false, tooDeep: 0, error: 'not valid JSON' }],
        };
    }
    const found = new Map<string, PolicyView>();
    let ignored = 0;
    const counter: DepthCounter = { tooDeep: 0 };

    const walk = (node: unknown, depth: number) => {
        if (node === null || node === undefined) return;
        if (depth > MAX_DEPTH) {
            counter.tooDeep += countObjects(node);
            return;
        }
        if (Array.isArray(node)) {
            node.forEach((n) => walk(n, depth + 1));
            return;
        }
        if (typeof node !== 'object') return;
        const obj = node as Record<string, unknown>;
        const policy = toPolicy(obj, counter);
        if (policy) {
            const key = policyKey(policy);
            if (!found.has(key)) found.set(key, policy);
            return;
        }
        if (Object.keys(obj).length > 0 && !('@odata.context' in obj)) ignored += 1;
        for (const value of Object.values(obj)) {
            if (value && typeof value === 'object') walk(value, depth + 1);
        }
    };

    walk(data, 0);
    if (!found.size) errors.push('No Intune policies found in that file.');
    const paged = typeof (data as Record<string, unknown> | null)?.['@odata.nextLink'] === 'string';
    return {
        policies: [...found.values()],
        ignored,
        errors,
        paged,
        files: [{ name, policies: found.size, paged, tooDeep: counter.tooDeep, error: found.size ? null : errors[0] }],
    };
}

/**
 * Parse every file on its own, then merge. Joining several JSON documents into
 * one string is not valid JSON.
 */
export function parseMany(texts: string[], names: string[] = []): Parsed {
    const merged = new Map<string, PolicyView>();
    const files: FileResult[] = [];
    let ignored = 0;
    let paged = false;
    // the same file dropped twice is one file, not two rows and not two policies
    const seen = new Set<string>();
    texts.forEach((text, i) => {
        const name = names[i] ?? `File ${i + 1}`;
        const signature = `${name}\u0000${text}`;
        if (seen.has(signature)) return;
        seen.add(signature);
        const r = parseExport(text, name);
        ignored += r.ignored;
        paged = paged || r.paged;
        files.push(...r.files);
        for (const p of r.policies) {
            const key = policyKey(p);
            if (!merged.has(key)) merged.set(key, p);
        }
    });
    const errors = files.filter((f) => f.error).map((f) => (files.length > 1 ? `${f.name}: ${f.error}` : (f.error as string)));
    return { policies: [...merged.values()], ignored, errors, files, paged };
}
