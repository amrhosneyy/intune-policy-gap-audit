// A hand-built sample export, shaped like a Microsoft Graph dump of Intune
// policies: a compliance collection, a configuration collection and a Settings
// Catalog collection in one file, which is what a folder of exports looks like
// after this page reads it.
//
// Property names and values follow the Microsoft Graph beta resource docs for
// each policy type: windows10EndpointProtectionConfiguration only carries the
// Defender, BitLocker and firewall properties in beta, and windowsFirewallNetworkProfile
// stores firewallEnabled as notConfigured / blocked / allowed. Settings Catalog
// entries use definition IDs and option values from the settings catalog dump the
// README names. Names, ids and groups are invented; nothing here comes from a real
// tenant.
export const SAMPLE = JSON.stringify(
    {
        '@odata.context': 'https://graph.microsoft.com/beta/$metadata#deviceManagement',
        value: [
            {
                '@odata.type': '#microsoft.graph.windows10CompliancePolicy',
                id: '0f1a2b3c-1111-4a11-9a11-aaaaaaaaaaaa',
                displayName: 'Windows 10/11 - Company baseline',
                description: 'Main compliance policy for laptops',
                passwordRequired: true,
                passwordBlockSimple: true,
                passwordRequiredToUnlockFromIdle: true,
                passwordMinutesOfInactivityBeforeLock: 60,
                passwordExpirationDays: 0,
                passwordMinimumLength: 4,
                passwordMinimumCharacterSetCount: 1,
                passwordRequiredType: 'deviceDefault',
                passwordPreviousPasswordBlockCount: 0,
                requireHealthyDeviceReport: false,
                osMinimumVersion: '',
                osMaximumVersion: '',
                earlyLaunchAntiMalwareDriverEnabled: false,
                bitLockerEnabled: false,
                secureBootEnabled: true,
                codeIntegrityEnabled: true,
                storageRequireEncryption: false,
                assignments: [{ id: 'a1', target: { '@odata.type': '#microsoft.graph.allLicensedUsersAssignmentTarget' } }],
            },
            {
                '@odata.type': '#microsoft.graph.iosCompliancePolicy',
                id: '0f1a2b3c-2222-4a11-9a11-bbbbbbbbbbbb',
                displayName: 'iOS - Staff phones',
                passcodeRequired: true,
                passcodeBlockSimple: true,
                passcodeExpirationDays: 0,
                passcodeMinimumLength: 6,
                passcodeMinutesOfInactivityBeforeLock: 5,
                passcodePreviousPasscodeBlockCount: 5,
                passcodeMinimumCharacterSetCount: 0,
                passcodeRequiredType: 'numeric',
                osMinimumVersion: '16.0',
                securityBlockJailbrokenDevices: false,
                deviceThreatProtectionEnabled: false,
                deviceThreatProtectionRequiredSecurityLevel: 'unavailable',
                managedEmailProfileRequired: false,
                assignments: [{ id: 'a2', target: { '@odata.type': '#microsoft.graph.groupAssignmentTarget', groupId: 'g-ios' } }],
            },
            {
                '@odata.type': '#microsoft.graph.androidCompliancePolicy',
                id: '0f1a2b3c-3333-4a11-9a11-cccccccccccc',
                displayName: 'Android BYOD',
                passwordRequired: true,
                passwordMinimumLength: 6,
                passwordRequiredType: 'deviceDefault',
                passwordMinutesOfInactivityBeforeLock: 10,
                passwordExpirationDays: 0,
                passwordPreviousPasswordBlockCount: 0,
                securityPreventInstallAppsFromUnknownSources: false,
                securityDisableUsbDebugging: false,
                securityRequireVerifyApps: false,
                deviceThreatProtectionEnabled: false,
                deviceThreatProtectionRequiredSecurityLevel: 'notSet',
                securityBlockJailbrokenDevices: false,
                osMinimumVersion: '12.0',
                storageRequireEncryption: true,
                assignments: [{ id: 'a3', target: { '@odata.type': '#microsoft.graph.groupAssignmentTarget', groupId: 'g-byod' } }],
            },
            {
                '@odata.type': '#microsoft.graph.windows10EndpointProtectionConfiguration',
                id: '0f1a2b3c-4444-4a11-9a11-dddddddddddd',
                displayName: 'Defender - Desktops',
                defenderAllowRealTimeMonitoring: true,
                defenderAllowCloudProtection: false,
                defenderAllowBehaviorMonitoring: true,
                defenderAllowScanArchiveFiles: false,
                defenderAllowScanDownloads: true,
                defenderAllowScanNetworkFiles: false,
                defenderPotentiallyUnwantedAppAction: 'auditMode',
                defenderNetworkProtectionType: 'userDefined',
                defenderCloudBlockLevel: 'high',
                defenderBlockEndUserAccess: false,
                bitLockerEncryptDevice: true,
                bitLockerDisableWarningForOtherDiskEncryption: true,
                bitLockerSystemDrivePolicy: {
                    encryptionMethod: 'xtsAes256',
                    startupAuthenticationRequired: false,
                    startupAuthenticationBlockWithoutTpmChip: false,
                    startupAuthenticationTpmUsage: 'required',
                    startupAuthenticationTpmPinUsage: 'allowed',
                    startupAuthenticationTpmKeyUsage: 'allowed',
                    startupAuthenticationTpmPinAndKeyUsage: 'allowed',
                    minimumPinLength: 6,
                },
                firewallProfileDomain: {
                    firewallEnabled: 'allowed',
                    inboundConnectionsRequired: true,
                    inboundConnectionsBlocked: false,
                },
                firewallProfilePrivate: {
                    firewallEnabled: 'blocked',
                    inboundConnectionsRequired: false,
                    inboundConnectionsBlocked: true,
                },
                firewallProfilePublic: {
                    firewallEnabled: 'allowed',
                    inboundConnectionsRequired: false,
                    inboundConnectionsBlocked: true,
                },
                smartScreenEnableInShell: false,
                smartScreenBlockOverrideForFiles: false,
                assignments: [{ id: 'a4', target: { '@odata.type': '#microsoft.graph.groupAssignmentTarget', groupId: 'g-win' } }],
            },
            {
                name: 'Windows - Endpoint hardening',
                description: 'Exported from the admin center',
                platforms: 'windows10',
                technologies: 'mdm',
                settings: [
                    {
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance',
                            settingDefinitionId: 'device_vendor_msft_policy_config_smartscreen_enablesmartscreeninshell',
                            choiceSettingValue: {
                                value: 'device_vendor_msft_policy_config_smartscreen_enablesmartscreeninshell_1',
                                children: [],
                            },
                        },
                    },
                    {
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance',
                            settingDefinitionId: 'device_vendor_msft_policy_config_smartscreen_preventoverrideforfilesinshell',
                            choiceSettingValue: {
                                value: 'device_vendor_msft_policy_config_smartscreen_preventoverrideforfilesinshell_0',
                                children: [],
                            },
                        },
                    },
                    {
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance',
                            settingDefinitionId:
                                'device_vendor_msft_policy_config_localpoliciessecurityoptions_interactivelogon_machineinactivitylimit',
                            simpleSettingValue: {
                                value: 600,
                            },
                        },
                    },
                    {
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance',
                            settingDefinitionId:
                                'device_vendor_msft_policy_config_localpoliciessecurityoptions_useraccountcontrol_runalladministratorsinadminapprovalmode',
                            simpleSettingValue: {
                                value: 1,
                            },
                        },
                    },
                    {
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance',
                            settingDefinitionId: 'device_vendor_msft_policy_config_defender_allowscriptscanning',
                            choiceSettingValue: {
                                value: 'device_vendor_msft_policy_config_defender_allowscriptscanning_1',
                                children: [],
                            },
                        },
                    },
                    {
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationSimpleSettingCollectionInstance',
                            settingDefinitionId: 'device_vendor_msft_policy_config_defender_excludedextensions',
                            simpleSettingCollectionValue: [
                                {
                                    '@odata.type': '#microsoft.graph.deviceManagementConfigurationStringSettingValue',
                                    value: 'exe',
                                },
                                {
                                    '@odata.type': '#microsoft.graph.deviceManagementConfigurationStringSettingValue',
                                    value: 'scr',
                                },
                            ],
                        },
                    },
                ],
            },
            {
                '@odata.type': '#microsoft.graph.deviceManagementConfigurationPolicy',
                id: '0f1a2b3c-5555-4a11-9a11-eeeeeeeeeeee',
                name: 'Defender ASR - pilot ring',
                description: 'Pilot ASR rules for the IT group',
                platforms: 'windows10',
                technologies: 'mdm,microsoftSense',
                isAssigned: false,
                settingCount: 4,
                settings: [
                    {
                        id: 's1',
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance',
                            settingDefinitionId: 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring',
                            simpleSettingValue: {
                                '@odata.type': '#microsoft.graph.deviceManagementConfigurationIntegerSettingValue',
                                value: 1,
                            },
                        },
                    },
                    {
                        id: 's2',
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance',
                            settingDefinitionId: 'device_vendor_msft_policy_config_defender_puaprotection',
                            choiceSettingValue: {
                                value: 'device_vendor_msft_policy_config_defender_puaprotection_0',
                                children: [],
                            },
                        },
                    },
                    {
                        id: 's3',
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationSimpleSettingInstance',
                            settingDefinitionId: 'device_vendor_msft_policy_config_defender_allowcloudprotection',
                            simpleSettingValue: {
                                '@odata.type': '#microsoft.graph.deviceManagementConfigurationIntegerSettingValue',
                                value: 1,
                            },
                        },
                    },
                    {
                        id: 's4',
                        settingInstance: {
                            '@odata.type': '#microsoft.graph.deviceManagementConfigurationGroupSettingCollectionInstance',
                            settingDefinitionId: 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules',
                            groupSettingCollectionValue: [
                                {
                                    children: [
                                        {
                                            '@odata.type':
                                                '#microsoft.graph.deviceManagementConfigurationChoiceSettingInstance',
                                            settingDefinitionId:
                                                'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_blockofficeapplicationsfromcreatingexecutablecontent',
                                            choiceSettingValue: {
                                                value: 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_blockofficeapplicationsfromcreatingexecutablecontent_audit',
                                                children: [],
                                            },
                                        },
                                    ],
                                },
                            ],
                        },
                    },
                ],
                assignments: [],
            },
        ],
    },
    null,
    2,
);
