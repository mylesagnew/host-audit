#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only security and health audit for a single Windows Server.

.DESCRIPTION
    winserver-audit is the Windows Server auditor of host-audit
    (https://github.com/mylesagnew/host-audit), next to the Linux (vps-audit)
    and macOS (mac-audit) auditors. It runs read-only checks (RDP,
    firewall, patching, account lockout, Defender, SMB, credential protection,
    audit policy, exposed ports, ...) and prints PASS/WARN/FAIL/N/A results with
    stable check ids, so the result can be filed as evidence or gate a pipeline.

    It makes no network calls and changes nothing unless you ask for it
    (-PublicIp, -Webhook, -RemediateApply). Run it from an elevated prompt for a
    complete audit; without elevation the checks that need admin rights are
    reported as unverified or N/A, never as a false PASS.

    Run with -Help for the full option list, or see README.md.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\winserver-audit.ps1

.EXAMPLE
    .\winserver-audit.ps1 -Json -Strict -NoReport > audit.json

.LINK
    https://github.com/mylesagnew/host-audit
#>

# A plain param block (no [CmdletBinding()] / [Parameter()]): PowerShell's own
# binding errors exit 1, which a CI gate would read as "findings". Keeping the
# script "simple" sends unknown arguments to $args instead, so we can reject
# them with exit 2 ourselves. Lists accept "a,b" because -File passes one string.
# The hyphenated aliases plus Resolve-LongOption accept the same GNU-style long
# options as the Linux and macOS auditors (--json, --no-report, --output FILE).
param(
    [switch]$Json,
    [switch]$Jsonl,
    [switch]$Sarif,
    [switch]$Markdown,
    [switch]$Md,
    [switch]$Html,
    [string]$Output,
    [Alias('no-report')][switch]$NoReport,
    [switch]$Strict,
    [string[]]$Ignore,
    [Alias('fail-on')][string[]]$FailOn,
    [string]$Baseline,
    [Alias('fail-on-drift')][switch]$FailOnDrift,
    [string]$Policy,
    [Alias('list-checks')][switch]$ListChecks,
    [Alias('public-ip')][switch]$PublicIp,
    [Alias('no-public-ip')][switch]$NoPublicIp,
    [string]$Webhook,
    [Alias('webhook-on')][string]$WebhookOn,
    [switch]$Remediate,
    [Alias('remediate-apply')][switch]$RemediateApply,
    [Alias('remediate-only')][string[]]$RemediateOnly,
    [switch]$Version,
    [Alias('h')][switch]$Help
)

Set-StrictMode -Version 2.0

# Tool identity (COMMIT is stamped in released artifacts by the release workflow)
$script:WA_VERSION = '0.2.0'
$script:WA_COMMIT = 'unknown'
$script:WA_NAME = 'winserver-audit'
$script:WA_URL = 'https://github.com/mylesagnew/host-audit'

# ===========================================================================
# Static check metadata. Order here is the order checks are listed and run.
#   sev  = inherent risk weight (critical/high/medium/low/info), reported
#          regardless of the result; combine it with the status for triage.
#   cis  = INDICATIVE CIS Microsoft Windows Server Benchmark section refs.
#          Guidance only, not a certified mapping.
#   rem  = remediation text.
# ===========================================================================
$script:CheckMeta = [ordered]@{
    'pending-reboot'         = @{ name = 'Pending Reboot'; sev = 'low'; cis = @(); rem = 'Reboot during a maintenance window to finish installing updates.' }
    'rdp-nla'                = @{ name = 'RDP Network Level Authentication'; sev = 'high'; cis = @('18'); rem = 'Require NLA: set UserAuthentication=1 on the RDP-Tcp listener (or the "Require user authentication ... NLA" GPO).' }
    'rdp-security-layer'     = @{ name = 'RDP Security Layer'; sev = 'medium'; cis = @('18'); rem = 'Set the RDP security layer to SSL/TLS (SecurityLayer=2) and use a trusted certificate.' }
    'rdp-port'               = @{ name = 'RDP Port'; sev = 'low'; cis = @(); rem = 'Do not expose RDP to the internet; publish it only via VPN, a bastion or a gateway. A non-default port only cuts scan noise.' }
    'openssh-password-auth'  = @{ name = 'OpenSSH Password Authentication'; sev = 'high'; cis = @(); rem = "Set 'PasswordAuthentication no' in %ProgramData%\ssh\sshd_config and use key-based authentication." }
    'firewall'               = @{ name = 'Windows Firewall'; sev = 'high'; cis = @('9'); rem = 'Enable Windows Defender Firewall on the Domain, Private and Public profiles with inbound default Block.' }
    'auto-updates'           = @{ name = 'Automatic Updates'; sev = 'medium'; cis = @('18'); rem = 'Configure automatic updates (AUOptions=4) or a managed patch tool (WSUS, Azure Update Manager, RMM) and keep wuauserv enabled.' }
    'system-updates'         = @{ name = 'Pending Updates'; sev = 'high'; cis = @(); rem = 'Install pending security and critical updates (Settings > Windows Update, sconfig, or your patch tool).' }
    'patch-age'              = @{ name = 'Patch Age'; sev = 'medium'; cis = @(); rem = 'Install the latest cumulative update; monthly patching keeps this under ~35 days.' }
    'account-lockout'        = @{ name = 'Account Lockout'; sev = 'medium'; cis = @('1.2'); rem = 'Set an account lockout threshold of 1-10 invalid attempts (secpol.msc > Account Lockout Policy).' }
    'security-log'           = @{ name = 'Security Log Access'; sev = 'info'; cis = @(); rem = 'Run elevated so the Security event log can be read.' }
    'failed-logins'          = @{ name = 'Failed Logins (24h)'; sev = 'medium'; cis = @(); rem = 'Investigate event 4625 sources; restrict RDP/SMB exposure and enforce lockout and MFA.' }
    'running-services'       = @{ name = 'Running Services'; sev = 'low'; cis = @('5'); rem = 'Disable services you do not need to reduce attack surface.' }
    'port-security'          = @{ name = 'Port Security'; sev = 'high'; cis = @(); rem = 'Firewall or unbind internet-facing services that need not be public.' }
    'disk-usage'             = @{ name = 'Disk Usage'; sev = 'medium'; cis = @(); rem = 'Free or expand the system drive before it fills and disrupts services and logging.' }
    'memory-usage'           = @{ name = 'Memory Usage'; sev = 'low'; cis = @(); rem = 'Investigate memory pressure; add RAM or tune workloads.' }
    'cpu-usage'              = @{ name = 'CPU Usage'; sev = 'low'; cis = @(); rem = 'Investigate sustained CPU load; tune or scale the workload.' }
    'audit-policy'           = @{ name = 'Audit Policy'; sev = 'medium'; cis = @('17'); rem = 'Enable Advanced Audit Policy: Credential Validation, Logon and User Account Management (Success and Failure); Special Logon, Security Group Management and Audit Policy Change (Success).' }
    'powershell-logging'     = @{ name = 'PowerShell Script Block Logging'; sev = 'medium'; cis = @('18'); rem = 'Enable "Turn on PowerShell Script Block Logging" by Group Policy.' }
    'password-policy'        = @{ name = 'Password Policy'; sev = 'medium'; cis = @('1.1'); rem = 'Set Minimum password length >= 12 (14 recommended) and enable complexity (secpol.msc > Password Policy).' }
    'smb1'                   = @{ name = 'SMBv1'; sev = 'high'; cis = @('18.4'); rem = 'Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false (and remove the FS-SMB1 feature).' }
    'smb-signing'            = @{ name = 'SMB Signing'; sev = 'medium'; cis = @('2.3'); rem = 'Require SMB signing: Set-SmbServerConfiguration -RequireSecuritySignature $true.' }
    'guest-account'          = @{ name = 'Guest Account'; sev = 'medium'; cis = @('2.3'); rem = 'Disable the built-in Guest account.' }
    'builtin-admin'          = @{ name = 'Built-in Administrator'; sev = 'low'; cis = @('2.3'); rem = 'Disable or rename the built-in Administrator account (RID 500) and use named admin accounts.' }
    'local-admins'           = @{ name = 'Local Administrators'; sev = 'medium'; cis = @(); rem = 'Keep the local Administrators group to the minimum; use LAPS for the local admin password.' }
    'unquoted-service-paths' = @{ name = 'Unquoted Service Paths'; sev = 'high'; cis = @(); rem = 'Quote the ImagePath of each listed service (HKLM\SYSTEM\CurrentControlSet\Services\<name>).' }
    'defender'               = @{ name = 'Microsoft Defender'; sev = 'high'; cis = @('18'); rem = 'Enable Microsoft Defender Antivirus real-time protection and keep signatures current, or confirm a third-party EDR is active.' }
    'wdigest'                = @{ name = 'WDigest Credential Caching'; sev = 'high'; cis = @('18.4'); rem = 'Set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential=0.' }
    'lsa-protection'         = @{ name = 'LSA Protection'; sev = 'medium'; cis = @('18.4'); rem = 'Enable LSA protection (HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL=1) after testing drivers and plug-ins; reboot required.' }
    'uac'                    = @{ name = 'User Account Control'; sev = 'medium'; cis = @('2.3'); rem = 'Keep UAC on (EnableLUA=1) and prompt admins for consent (ConsentPromptBehaviorAdmin=2 or 5).' }
    'ntlm-level'             = @{ name = 'LAN Manager Auth Level'; sev = 'medium'; cis = @('2.3'); rem = 'Set "Network security: LAN Manager authentication level" to "Send NTLMv2 response only. Refuse LM & NTLM" (LmCompatibilityLevel=5).' }
    'winrm-security'         = @{ name = 'WinRM Security'; sev = 'high'; cis = @('18'); rem = 'Disallow unencrypted WinRM traffic and Basic authentication on the WinRM service; prefer an HTTPS listener.' }
    'tls-legacy'             = @{ name = 'Legacy TLS/SSL'; sev = 'medium'; cis = @(); rem = 'Disable SSL 2.0/3.0 and TLS 1.0/1.1 for SCHANNEL servers (HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols).' }
    'llmnr'                  = @{ name = 'LLMNR'; sev = 'low'; cis = @('18'); rem = 'Disable multicast name resolution (GPO "Turn off multicast name resolution", EnableMulticast=0).' }
    'print-spooler'          = @{ name = 'Print Spooler'; sev = 'medium'; cis = @('5'); rem = 'Stop and disable the Print Spooler service unless this server is a print server.' }
}

# The subset with an allowlisted auto-remediation (see Get-RemediationPlan).
$script:REMEDIABLE_IDS = @('smb1', 'wdigest', 'guest-account', 'rdp-nla')

# Policy keys and their defaults. A threshold check is PASS below *_WARN,
# WARN below *_FAIL, else FAIL.
$script:PolicyDefaults = [ordered]@{
    FAILED_LOGINS_WARN = 25;  FAILED_LOGINS_FAIL = 100
    SERVICES_WARN      = 130; SERVICES_FAIL      = 180
    PUBLIC_PORTS_WARN  = 6;   PUBLIC_PORTS_FAIL  = 10
    DISK_WARN          = 70;  DISK_FAIL          = 90
    MEM_WARN           = 80;  MEM_FAIL           = 95
    CPU_WARN           = 70;  CPU_FAIL           = 90
    ADMINS_WARN        = 3;   ADMINS_FAIL        = 6
    PATCH_AGE_WARN     = 35;  PATCH_AGE_FAIL     = 60
    AV_SIG_AGE_WARN    = 3;   AV_SIG_AGE_FAIL    = 7
}

# Well-known SIDs used by the ACL checks (locale independent).
$script:SID_SYSTEM = 'S-1-5-18'
$script:SID_ADMINS = 'S-1-5-32-544'
$script:SID_TRUSTEDINSTALLER = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
# Principals that must never be able to write a file that steers a root audit.
$script:BROAD_SIDS = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-7', 'S-1-5-32-546')
# WriteData|AppendData|WRITE_DAC|WRITE_OWNER|GENERIC_ALL|GENERIC_WRITE
$script:WRITE_MASK = 0x2 -bor 0x4 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000

# ===========================================================================
# Pure evaluators: NO host access and NO side effects. Each returns a verdict
# object (Status, Message) so it can be unit-tested against mocked host state.
# The live checks further down feed them values gathered from the system.
# ===========================================================================

function New-Verdict {
    param([string]$Status, [string]$Message)
    [pscustomobject]@{ Status = $Status; Message = $Message }
}

# Get-ThresholdStatus VALUE WARN_AT FAIL_AT
#   VALUE < WARN_AT => PASS ; VALUE < FAIL_AT => WARN ; else FAIL.
#   A value that is not a non-negative integer (the measurement failed) yields
#   NA instead of a bogus FAIL, so a missing tool never masquerades as a finding.
function Get-ThresholdStatus {
    param($Value, [int]$WarnAt, [int]$FailAt)
    if ($null -eq $Value -or "$Value" -notmatch '^[0-9]{1,12}$') { return 'NA' }
    $v = [int64]"$Value"
    if ($v -lt $WarnAt) { return 'PASS' }
    if ($v -lt $FailAt) { return 'WARN' }
    return 'FAIL'
}

function Get-VerdictPendingReboot {
    param([string[]]$Reasons)
    $r = @($Reasons | Where-Object { $_ })
    if ($r.Count -eq 0) { return New-Verdict PASS 'No pending reboot' }
    New-Verdict WARN ("Reboot pending ({0}) - restart in a maintenance window" -f ($r -join ', '))
}

# RDP: $Enabled = RDP connections allowed; $Nla = effective UserAuthentication.
function Get-VerdictRdpNla {
    param([bool]$Enabled, $Nla)
    if (-not $Enabled) { return New-Verdict NA 'Remote Desktop is disabled' }
    if ("$Nla" -eq '1') { return New-Verdict PASS 'RDP requires Network Level Authentication' }
    New-Verdict FAIL 'RDP does not require Network Level Authentication - pre-auth sessions are exposed'
}

function Get-VerdictRdpSecurityLayer {
    param([bool]$Enabled, $Layer)
    if (-not $Enabled) { return New-Verdict NA 'Remote Desktop is disabled' }
    switch ("$Layer") {
        '2' { return New-Verdict PASS 'RDP security layer is SSL/TLS' }
        '1' { return New-Verdict WARN 'RDP security layer is Negotiate - set SSL/TLS (2) so clients cannot fall back to native RDP encryption' }
        '0' { return New-Verdict FAIL 'RDP security layer is native RDP encryption (no server authentication)' }
        default { return New-Verdict WARN "RDP security layer could not be determined (value '$Layer')" }
    }
}

function Get-VerdictRdpPort {
    param([bool]$Enabled, $Port)
    if (-not $Enabled) { return New-Verdict NA 'Remote Desktop is disabled' }
    if ("$Port" -notmatch '^[0-9]+$') { return New-Verdict WARN 'RDP port could not be determined' }
    if ([int]$Port -eq 3389) {
        return New-Verdict WARN 'RDP listens on the default port 3389 - make sure it is not reachable from the internet'
    }
    New-Verdict PASS "RDP listens on non-default port $Port (still keep it off the internet)"
}

function Get-VerdictSshPassword {
    param([string]$Value)
    if ($Value -eq 'no') { return New-Verdict PASS 'Password authentication is disabled, key-based auth only' }
    New-Verdict FAIL 'Password authentication is enabled - use key-based authentication only'
}

# Get-VerdictUnverified VERDICT
#   Used when the OpenSSH verdict came from reading sshd_config instead of the
#   daemon's effective config (`sshd -T`, needs elevation). A PASS there is not
#   proof (Include, Match and first-match-wins are not resolved): report WARN.
function Get-VerdictUnverified {
    param($Verdict)
    $suffix = ' [unverified: effective config unavailable, run elevated]'
    if ($Verdict.Status -eq 'PASS') { return New-Verdict WARN ($Verdict.Message + $suffix) }
    New-Verdict $Verdict.Status ($Verdict.Message + $suffix)
}

# Profiles: objects with Name, Enabled (bool) and Inbound ('Block'|'Allow'|
# 'NotConfigured'). NotConfigured inbound means the Windows default, Block.
function Get-VerdictFirewall {
    param([object[]]$Profiles)
    $p = @($Profiles)
    if ($p.Count -eq 0) { return New-Verdict NA 'Firewall profiles could not be read' }
    $off = @($p | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
    $allow = @($p | Where-Object { $_.Enabled -and "$($_.Inbound)" -eq 'Allow' } | ForEach-Object { $_.Name })
    if ($off.Count -gt 0) { return New-Verdict FAIL ("Firewall is OFF for profile(s): {0}" -f ($off -join ', ')) }
    if ($allow.Count -gt 0) { return New-Verdict FAIL ("Inbound default is Allow for profile(s): {0}" -f ($allow -join ', ')) }
    New-Verdict PASS ("Firewall enabled with inbound default Block on all {0} profiles" -f $p.Count)
}

# NoAutoUpdate / AUOptions are the policy values (null when not set by policy);
# ServiceDisabled = wuauserv start type is Disabled; Wsus = UseWUServer=1.
function Get-VerdictAutoUpdate {
    param($NoAutoUpdate, $AuOptions, [bool]$ServiceDisabled, [bool]$Wsus)
    if ($ServiceDisabled) { return New-Verdict FAIL 'Windows Update service (wuauserv) is disabled' }
    if ("$NoAutoUpdate" -eq '1') { return New-Verdict FAIL 'Automatic updates are turned off by policy (NoAutoUpdate=1)' }
    $src = 'Microsoft Update'
    if ($Wsus) { $src = 'WSUS' }
    switch ("$AuOptions") {
        '4' { return New-Verdict PASS "Updates download and install automatically on a schedule (AUOptions=4, source: $src)" }
        '5' { return New-Verdict WARN "Local admins choose the update setting (AUOptions=5, source: $src) - confirm patching is managed" }
        '3' { return New-Verdict WARN "Updates download automatically but install manually (AUOptions=3, source: $src)" }
        '2' { return New-Verdict WARN "Updates only notify before download (AUOptions=2, source: $src)" }
        '7' { return New-Verdict WARN "Updates download automatically, install and restart manually (AUOptions=7, source: $src)" }
        default {
            return New-Verdict WARN "Automatic updates are not configured by policy (source: $src) - confirm a patch tool (WSUS, Azure Update Manager, RMM) owns this server"
        }
    }
}

# Get-VerdictPendingUpdate SECURITY TOTAL SEARCH_AGE_DAYS
#   Counts come from the local Windows Update agent cache (no network call), so
#   they are only as fresh as the last successful scan. A stale or missing scan
#   turns a PASS into WARN instead of claiming the host is up to date.
function Get-VerdictPendingUpdate {
    param($Security, $Total, $SearchAgeDays, [int]$StaleAfter = 7)
    if ("$Security" -notmatch '^[0-9]+$' -or "$Total" -notmatch '^[0-9]+$') {
        return New-Verdict NA 'Pending updates could not be queried (Windows Update agent unavailable)'
    }
    $sec = [int]$Security; $all = [int]$Total
    if ($sec -gt 0) {
        $v = New-Verdict FAIL "$sec security/critical update(s) pending (of $all total) - install them now"
    } elseif ($all -gt 0) {
        $v = New-Verdict WARN "$all non-security update(s) pending - schedule maintenance"
    } else {
        $v = New-Verdict PASS 'No pending updates in the Windows Update cache'
    }
    if ($null -eq $SearchAgeDays -or "$SearchAgeDays" -notmatch '^[0-9]+$') {
        if ($v.Status -eq 'PASS') { return New-Verdict WARN 'No pending updates in the cache, but no successful update scan was recorded - result unverified' }
        return $v
    }
    if ([int]$SearchAgeDays -gt $StaleAfter) {
        $note = " [cache is $SearchAgeDays days old - run a Windows Update scan]"
        if ($v.Status -eq 'PASS') { return New-Verdict WARN ('No pending updates in the cache' + $note) }
        return New-Verdict $v.Status ($v.Message + $note)
    }
    $v
}

function Get-VerdictLockout {
    param($Threshold)
    if ("$Threshold" -notmatch '^[0-9]+$') { return New-Verdict NA 'Account lockout policy could not be read (run elevated)' }
    $t = [int]$Threshold
    if ($t -eq 0) { return New-Verdict FAIL 'No account lockout threshold - unlimited password guessing' }
    if ($t -le 10) { return New-Verdict PASS "Accounts lock after $t invalid attempt(s)" }
    New-Verdict WARN "Account lockout threshold is $t attempts - use 10 or fewer"
}

# Audit settings: hashtable GUID -> integer setting (0 none, 1 success,
# 2 failure, 3 both). Required: hashtable GUID -> @{ name; mask }.
function Get-VerdictAuditPolicy {
    param([hashtable]$Settings, [System.Collections.IDictionary]$Required)
    if ($null -eq $Settings -or $Settings.Count -eq 0) {
        return New-Verdict NA 'Audit policy could not be read (run elevated)'
    }
    $none = New-Object System.Collections.Generic.List[string]
    $partial = New-Object System.Collections.Generic.List[string]
    foreach ($guid in $Required.Keys) {
        $req = $Required[$guid]
        $have = 0
        if ($Settings.ContainsKey($guid)) { $have = [int]$Settings[$guid] }
        if ($have -eq 0) { $none.Add($req.name) }
        elseif (($have -band $req.mask) -ne $req.mask) { $partial.Add($req.name) }
    }
    if ($none.Count -gt 0) { return New-Verdict FAIL ("Not audited: {0}" -f ($none -join ', ')) }
    if ($partial.Count -gt 0) { return New-Verdict WARN ("Partially audited (missing Success or Failure): {0}" -f ($partial -join ', ')) }
    New-Verdict PASS 'Key logon, account management and policy-change events are audited'
}

function Get-VerdictScriptBlockLogging {
    param($Enabled)
    if ("$Enabled" -eq '1') { return New-Verdict PASS 'PowerShell script block logging is enabled' }
    New-Verdict WARN 'PowerShell script block logging is not enabled - attacker PowerShell would leave little trace'
}

function Get-VerdictPasswordPolicy {
    param($MinLength, $Complexity)
    if ("$MinLength" -notmatch '^[0-9]+$') { return New-Verdict NA 'Password policy could not be read (run elevated)' }
    $len = [int]$MinLength
    if ($len -lt 12) { return New-Verdict FAIL "Minimum password length is $len - require at least 12 (14 recommended)" }
    if ("$Complexity" -ne '1') { return New-Verdict WARN "Minimum length $len is good, but password complexity is disabled" }
    New-Verdict PASS "Minimum password length $len with complexity enabled"
}

function Get-VerdictSmb1 {
    param($Enabled)
    if ($null -eq $Enabled) { return New-Verdict NA 'SMB server configuration could not be read' }
    if ([bool]$Enabled) { return New-Verdict FAIL 'SMBv1 is enabled on the SMB server' }
    New-Verdict PASS 'SMBv1 is disabled'
}

function Get-VerdictSmbSigning {
    param($Required)
    if ($null -eq $Required) { return New-Verdict NA 'SMB server configuration could not be read' }
    if ([bool]$Required) { return New-Verdict PASS 'The SMB server requires signing' }
    New-Verdict WARN 'The SMB server does not require signing - relay attacks are possible'
}

function Get-VerdictGuest {
    param($Disabled)
    if ($null -eq $Disabled) { return New-Verdict NA 'Built-in Guest account not found (domain controller or removed)' }
    if ([bool]$Disabled) { return New-Verdict PASS 'Guest account is disabled' }
    New-Verdict FAIL 'Guest account is enabled'
}

function Get-VerdictBuiltinAdmin {
    param($Disabled, [string]$Name)
    if ($null -eq $Disabled) { return New-Verdict NA 'Built-in Administrator account not found (domain controller?)' }
    if ([bool]$Disabled) { return New-Verdict PASS 'Built-in Administrator (RID 500) is disabled' }
    if ($Name -ieq 'Administrator') {
        return New-Verdict WARN "Built-in Administrator is enabled under its default name - disable or rename it"
    }
    New-Verdict PASS "Built-in Administrator is enabled but renamed ('$Name')"
}

# Test-UnquotedServicePath PATHNAME -> $true if the path is exploitable as an
#   unquoted service path: not quoted, and the executable part (up to and
#   including the first ".exe") contains a space.
function Test-UnquotedServicePath {
    param([string]$PathName)
    if ([string]::IsNullOrWhiteSpace($PathName)) { return $false }
    $p = $PathName.Trim()
    if ($p.StartsWith('"')) { return $false }
    $i = $p.IndexOf('.exe', [StringComparison]::OrdinalIgnoreCase)
    if ($i -lt 0) { return $false }
    $exe = $p.Substring(0, $i + 4)
    return $exe.Contains(' ')
}

function Get-VerdictUnquoted {
    param([string[]]$Services)
    $s = @($Services | Where-Object { $_ })
    if ($s.Count -eq 0) { return New-Verdict PASS 'No services with exploitable unquoted paths' }
    New-Verdict FAIL ("{0} service(s) with unquoted paths containing spaces: {1}" -f $s.Count, ($s -join ', '))
}

# Windows Security Center (root/SecurityCenter2, client SKUs only: Windows
# Server has no such namespace) reports each registered antivirus with a
# productState bitfield: bits 8-15 = engine state (0x10 on, 0x11 on but
# expired; 0x00 off, 0x01 snoozed) and bits 0-7 = signatures (0x00 current,
# 0x10 out of date). Returns third-party products only (Defender is read
# from Get-MpComputerStatus); unparseable states are skipped, never trusted.
function ConvertFrom-WscAntivirus {
    param([object[]]$Products)
    foreach ($p in @($Products | Where-Object { $null -ne $_ })) {
        $name = ''; $state = $null
        if ($p.PSObject.Properties['displayName']) { $name = "$($p.displayName)".Trim() }
        if ($p.PSObject.Properties['productState']) { $state = $p.productState }
        if (-not $name -or $name -match '^(Windows|Microsoft) Defender') { continue }
        $n = 0L
        if (-not [long]::TryParse("$state", [ref]$n) -or $n -lt 0) { continue }
        $engine = ($n -shr 8) -band 0xFF
        [pscustomobject]@{
            Name     = $name
            Enabled  = ($engine -eq 0x10 -or $engine -eq 0x11)
            UpToDate = ((($n -band 0xFF) -eq 0x00) -and $engine -ne 0x11)
        }
    }
}

# Defender: Present = the Defender cmdlets/service exist. ThirdParty = output
# of ConvertFrom-WscAntivirus; an enabled third-party AV stands in for a
# Defender that is absent, passive or off.
function Get-VerdictDefender {
    param([bool]$Present, $AvEnabled, $RealTime, $SigAge, [string]$Mode, [int]$WarnAt, [int]$FailAt, [object[]]$ThirdParty = @())
    $v = Get-VerdictDefenderOnly $Present $AvEnabled $RealTime $SigAge $Mode $WarnAt $FailAt
    if ($v.Status -eq 'PASS') { return $v }
    $on = @($ThirdParty | Where-Object { $null -ne $_ -and $_.Enabled })
    if ($on.Count -eq 0) { return $v }
    $current = @($on | Where-Object { $_.UpToDate })
    if ($current.Count -gt 0) {
        return New-Verdict PASS ("Third-party antivirus active with current signatures (Windows Security Center): {0}" -f (($current | ForEach-Object { $_.Name }) -join ', '))
    }
    New-Verdict WARN ("Third-party antivirus active but reports out-of-date signatures (Windows Security Center): {0}" -f (($on | ForEach-Object { $_.Name }) -join ', '))
}

function Get-VerdictDefenderOnly {
    param([bool]$Present, $AvEnabled, $RealTime, $SigAge, [string]$Mode, [int]$WarnAt, [int]$FailAt)
    if (-not $Present) {
        return New-Verdict WARN 'Microsoft Defender Antivirus is not available - confirm a third-party AV/EDR protects this server'
    }
    if ($Mode -match 'Passive|EDR Block') {
        return New-Verdict WARN "Microsoft Defender is in '$Mode' - confirm the primary AV/EDR is active"
    }
    if (-not [bool]$AvEnabled) { return New-Verdict FAIL 'Microsoft Defender Antivirus is disabled' }
    if (-not [bool]$RealTime) { return New-Verdict FAIL 'Microsoft Defender real-time protection is off' }
    switch (Get-ThresholdStatus $SigAge $WarnAt $FailAt) {
        'PASS' { return New-Verdict PASS "Defender real-time protection on, signatures $SigAge day(s) old" }
        'WARN' { return New-Verdict WARN "Defender signatures are $SigAge days old" }
        'FAIL' { return New-Verdict FAIL "Defender signatures are $SigAge days old - updates are not arriving" }
        default { return New-Verdict WARN 'Defender real-time protection on, but signature age is unknown' }
    }
}

function Get-VerdictWDigest {
    param($Value)
    if ("$Value" -eq '1') { return New-Verdict FAIL 'WDigest stores clear-text credentials in LSASS memory (UseLogonCredential=1)' }
    New-Verdict PASS 'WDigest clear-text credential caching is off'
}

function Get-VerdictLsaProtection {
    param($RunAsPpl)
    if ("$RunAsPpl" -eq '1' -or "$RunAsPpl" -eq '2') { return New-Verdict PASS "LSA runs as a protected process (RunAsPPL=$RunAsPpl)" }
    New-Verdict WARN 'LSA protection (RunAsPPL) is not enabled - LSASS credential theft is easier'
}

function Get-VerdictUac {
    param($EnableLua, $ConsentAdmin)
    if ("$EnableLua" -eq '0') { return New-Verdict FAIL 'User Account Control is disabled (EnableLUA=0)' }
    if ("$ConsentAdmin" -eq '0') { return New-Verdict WARN 'UAC elevates administrators without prompting (ConsentPromptBehaviorAdmin=0)' }
    New-Verdict PASS 'User Account Control is on and prompts administrators'
}

# LmCompatibilityLevel: absent means the OS default (3 on supported Windows).
function Get-VerdictNtlm {
    param($Level)
    if ($null -eq $Level -or "$Level" -notmatch '^[0-9]$') {
        return New-Verdict WARN 'LAN Manager auth level not set (OS default 3: NTLMv2 sent, LM/NTLM still accepted) - set 5'
    }
    $l = [int]$Level
    if ($l -ge 5) { return New-Verdict PASS "Only NTLMv2 is accepted (LmCompatibilityLevel=$l)" }
    if ($l -ge 3) { return New-Verdict WARN "NTLMv2 is sent but LM/NTLM are still accepted (LmCompatibilityLevel=$l) - set 5" }
    New-Verdict FAIL "LM/NTLMv1 responses may be sent (LmCompatibilityLevel=$l)"
}

function Get-VerdictWinRm {
    param([bool]$Running, $AllowUnencrypted, $AllowBasic)
    if (-not $Running) { return New-Verdict NA 'WinRM service is not running' }
    if ($null -eq $AllowUnencrypted -and $null -eq $AllowBasic) {
        return New-Verdict WARN 'WinRM is running but its service settings could not be read (run elevated)'
    }
    if ("$AllowUnencrypted" -match '^(1|true)$') { return New-Verdict FAIL 'WinRM allows unencrypted traffic' }
    if ("$AllowBasic" -match '^(1|true)$') { return New-Verdict WARN 'WinRM allows Basic authentication - use Kerberos/Negotiate or certificates' }
    New-Verdict PASS 'WinRM requires encryption and does not allow Basic authentication'
}

# Protocols: hashtable name -> 'enabled' | 'disabled' | 'default'
#   'default' = no explicit SCHANNEL setting, so the OS decides. SSL 2.0/3.0 are
#   off by default on supported Windows Server; TLS 1.0/1.1 are on by default
#   before Windows Server 2025, so 'default' for them is reported as WARN.
function Get-VerdictTlsLegacy {
    param([hashtable]$Protocols)
    if ($null -eq $Protocols -or $Protocols.Count -eq 0) { return New-Verdict NA 'SCHANNEL settings could not be read' }
    $fail = @(); $warn = @()
    foreach ($ssl in 'SSL 2.0', 'SSL 3.0') {
        if ($Protocols[$ssl] -eq 'enabled') { $fail += $ssl }
    }
    foreach ($tls in 'TLS 1.0', 'TLS 1.1') {
        if ($Protocols[$tls] -eq 'enabled') { $warn += "$tls (explicitly enabled)" }
        elseif ($Protocols[$tls] -eq 'default') { $warn += "$tls (OS default)" }
    }
    if ($fail.Count -gt 0) { return New-Verdict FAIL ("Obsolete protocol(s) enabled for SCHANNEL servers: {0}" -f ($fail -join ', ')) }
    if ($warn.Count -gt 0) { return New-Verdict WARN ("Legacy TLS not disabled: {0}" -f ($warn -join ', ')) }
    New-Verdict PASS 'SSL 2.0/3.0 and TLS 1.0/1.1 are disabled for SCHANNEL servers'
}

function Get-VerdictLlmnr {
    param($EnableMulticast)
    if ("$EnableMulticast" -eq '0') { return New-Verdict PASS 'LLMNR is disabled by policy' }
    New-Verdict WARN 'LLMNR is not disabled - name-resolution poisoning is possible on the local network'
}

function Get-VerdictSpooler {
    param($State, $StartMode)
    if ($null -eq $State) { return New-Verdict PASS 'Print Spooler service is not installed' }
    if ("$State" -eq 'Running') { return New-Verdict WARN 'Print Spooler is running - disable it unless this is a print server' }
    if ("$StartMode" -eq 'Disabled') { return New-Verdict PASS 'Print Spooler is disabled' }
    New-Verdict PASS "Print Spooler is stopped (start mode: $StartMode)"
}

# ===========================================================================
# Pure parsers for host data (unit-testable).
# ===========================================================================

# ConvertFrom-SecEditInf LINES -> hashtable of the [System Access] section.
function ConvertFrom-SecEditInf {
    param([string[]]$Lines)
    $out = @{}
    $in = $false
    foreach ($raw in $Lines) {
        $line = "$raw".Trim()
        if ($line -match '^\[(.+)\]$') { $in = ($Matches[1] -eq 'System Access'); continue }
        if ($in -and $line -match '^([A-Za-z]+)\s*=\s*(.*)$') { $out[$Matches[1]] = $Matches[2].Trim() }
    }
    $out
}

# ConvertFrom-AuditPolCsv LINES -> hashtable GUID(upper, braced) -> setting int.
#   `auditpol /backup` CSV: Machine Name, Policy Target, Subcategory,
#   Subcategory GUID, Inclusion Setting, Exclusion Setting, Setting Value.
#   Columns are read by position and the numeric Setting Value is used, so a
#   localised header or localised "Success and Failure" text does not matter.
function ConvertFrom-AuditPolCsv {
    param([string[]]$Lines)
    $out = @{}
    $data = @($Lines | Where-Object { "$_".Trim() } | Select-Object -Skip 1)
    if ($data.Count -eq 0) { return $out }
    $rows = $data | ConvertFrom-Csv -Header 'm', 't', 's', 'guid', 'inc', 'exc', 'val'
    foreach ($r in $rows) {
        # Two separate tests: a second -match would overwrite $Matches.
        if ("$($r.val)" -notmatch '^[0-3]$') { continue }
        if ("$($r.guid)" -match '^\{?([0-9A-Fa-f-]{36})\}?$') {
            $out['{' + $Matches[1].ToUpperInvariant() + '}'] = [int]$r.val
        }
    }
    $out
}

# Get-SshdOption LINES NAME DEFAULT
#   From `sshd -T` output (lower-case "key value" lines).
function Get-SshdOption {
    param([string[]]$Lines, [string]$Name, [string]$Default)
    foreach ($l in $Lines) {
        if ("$l" -match ('^' + [regex]::Escape($Name.ToLowerInvariant()) + '\s+(\S+)')) { return $Matches[1].ToLowerInvariant() }
    }
    $Default
}

# Get-SshdConfigFallback LINES NAME DEFAULT
#   Grep-style read of sshd_config (first match wins, stops at the first Match
#   block). Cannot resolve Include, so callers mark the verdict unverified.
function Get-SshdConfigFallback {
    param([string[]]$Lines, [string]$Name, [string]$Default)
    foreach ($l in $Lines) {
        $t = ("$l" -replace '#.*$', '').Trim()
        if ($t -match '^(?i)match\s') { break }
        if ($t -match ('^(?i)' + [regex]::Escape($Name) + '\s+(\S+)')) { return $Matches[1].ToLowerInvariant() }
    }
    $Default
}

# Test-LoopbackAddress ADDR -> $true for 127.0.0.0/8, ::1 and IPv4-mapped
#   loopback (::ffff:127.x). Wildcards (0.0.0.0, ::) and every other address
#   count as reachable from outside.
function Test-LoopbackAddress {
    param([string]$Address)
    $a = "$Address".Trim().Trim('[', ']')
    $pct = $a.IndexOf('%')
    if ($pct -ge 0) { $a = $a.Substring(0, $pct) }
    if ($a -eq '::1') { return $true }
    if ($a -match '^(::ffff:)?127\.') { return $true }
    return $false
}

# Get-PublicPortSummary ENTRIES DYNAMIC_START
#   ENTRIES: objects with LocalAddress and LocalPort (Get-NetTCPConnection
#   -State Listen). Returns Ports (sorted unique non-loopback ports below the
#   dynamic range) and Dynamic (count of non-loopback ports in the dynamic
#   range, which on Windows are mostly RPC endpoints and are excluded).
function Get-PublicPortSummary {
    param([object[]]$Entries, [int]$DynamicStart = 49152)
    $ports = New-Object System.Collections.Generic.SortedSet[int]
    $dyn = New-Object System.Collections.Generic.HashSet[int]
    foreach ($e in @($Entries)) {
        if ($null -eq $e) { continue }
        if (Test-LoopbackAddress $e.LocalAddress) { continue }
        $p = [int]$e.LocalPort
        if ($p -ge $DynamicStart) { [void]$dyn.Add($p) } else { [void]$ports.Add($p) }
    }
    [pscustomobject]@{ Ports = [int[]]@($ports); Dynamic = $dyn.Count }
}

# ===========================================================================
# Input validation and output safety (pure).
# ===========================================================================

# Split-IdList VALUES -> flat, trimmed id list ("a,b" and @('a','b') both work).
function Split-IdList {
    param([string[]]$Values)
    $out = @()
    foreach ($v in @($Values)) {
        # Whitespace too: PowerShell joins an unquoted a,b with a space when it
        # lands in a [string] parameter.
        foreach ($p in "$v".Split([char[]]", `t")) { if ($p.Trim()) { $out += $p.Trim() } }
    }
    , $out
}

# Find-UnknownId IDS ALLOWED -> the first id not in ALLOWED, or $null.
function Find-UnknownId {
    param([string[]]$Ids, [string[]]$Allowed)
    foreach ($id in @($Ids)) { if ($Allowed -notcontains $id) { return $id } }
    $null
}

# Test-WebhookUrl URL -> https only, and no whitespace, quotes, backslashes or
#   control characters.
function Test-WebhookUrl {
    param([string]$Url)
    if ($Url -notmatch '^https://.') { return $false }
    if ($Url -match '[\s"\\\x00-\x1f\x7f]') { return $false }
    $true
}

# ConvertTo-SafeText STRING: replace C0/C1 control characters with '?'
#   (newlines and tabs become spaces). Messages embed host-derived data such as
#   service paths, account names and hostnames; a value carrying ANSI escapes
#   must not be able to rewrite the operator's terminal or break a parser.
function ConvertTo-SafeText {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $s = $Text -replace "[`r`n`t]", ' '
    $s -replace '[\x00-\x1f\x7f-\x9f]', '?'
}

function ConvertTo-HtmlText {
    param([string]$Text)
    [System.Net.WebUtility]::HtmlEncode((ConvertTo-SafeText $Text))
}

function ConvertTo-MarkdownText {
    param([string]$Text)
    ((ConvertTo-SafeText $Text) -replace '\\', '\\') -replace '\|', '\|'
}

# ConvertTo-JsonString STRING -> a quoted JSON string literal. Hand-rolled so
# the output is identical on Windows PowerShell 5.1 and PowerShell 7.
function ConvertTo-JsonString {
    param([string]$Text)
    $s = ConvertTo-SafeText $Text
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    foreach ($ch in $s.ToCharArray()) {
        switch ($ch) {
            '"' { [void]$sb.Append('\"') }
            '\' { [void]$sb.Append('\\') }
            '<' { [void]$sb.Append('\u003c') }
            '>' { [void]$sb.Append('\u003e') }
            '&' { [void]$sb.Append('\u0026') }
            default {
                if ([int]$ch -gt 126) { [void]$sb.Append(('\u{0:x4}' -f [int]$ch)) } else { [void]$sb.Append($ch) }
            }
        }
    }
    [void]$sb.Append('"')
    $sb.ToString()
}

function ConvertTo-JsonArray {
    param([string[]]$Items)
    '[' + ((@($Items | Where-Object { $null -ne $_ }) | ForEach-Object { ConvertTo-JsonString $_ }) -join ',') + ']'
}

# Read-PolicyFile LINES -> hashtable of overrides, or throws "line N: reason".
#   KEY=INTEGER only; never evaluated. Errors cite the line number, never the
#   line content, so --policy cannot be used to echo a file it should not read.
function Read-PolicyLine {
    param([string[]]$Lines, [string[]]$Keys)
    $out = @{}
    $n = 0
    foreach ($raw in $Lines) {
        $n++
        $line = ("$raw" -replace '#.*$', '') -replace '\s', ''
        if (-not $line) { continue }
        if ($line -notmatch '^([A-Z_]+)=(.*)$') { throw "policy line $n is not KEY=INTEGER" }
        $k = $Matches[1]; $v = $Matches[2]
        if ($Keys -notcontains $k) { throw "unknown policy key on line $n" }
        if ($v -notmatch '^[0-9]{1,9}$') { throw "policy value for $k (line $n) must be an integer" }
        $out[$k] = [int]$v
    }
    $out
}

# Find-PolicyOrderError POLICY -> the first "X_WARN (a) is greater than X_FAIL (b)"
function Find-PolicyOrderError {
    param([System.Collections.IDictionary]$Policy)
    foreach ($k in @($Policy.Keys)) {
        if ($k -notmatch '^(.+)_WARN$') { continue }
        $f = $Matches[1] + '_FAIL'
        if ($Policy.Contains($f) -and [int]$Policy[$k] -gt [int]$Policy[$f]) {
            return "policy $k ($($Policy[$k])) is greater than $f ($($Policy[$f]))"
        }
    }
    $null
}

# Test-BroadWriteAce ACES -> $true if any Allow ACE grants a write-class right
#   to Everyone / Authenticated Users / Users / Interactive / Anonymous / Guests.
#   ACES: objects with Sid (string), Allow (bool) and Mask (int).
function Test-BroadWriteAce {
    param([object[]]$Aces, [int]$Mask = $script:WRITE_MASK)
    foreach ($a in @($Aces)) {
        if ($null -eq $a) { continue }
        if ($a.Allow -and ($script:BROAD_SIDS -contains $a.Sid) -and (([int64]$a.Mask -band $Mask) -ne 0)) { return $true }
    }
    $false
}

# --- drift (pure) ---------------------------------------------------------

function Get-StatusRank {
    param([string]$Status)
    switch ($Status) { 'FAIL' { 2 } 'WARN' { 1 } default { 0 } }
}

# Compare-Baseline CURRENT BASELINE
#   CURRENT/BASELINE: ordered maps id -> status. Returns Regressed/Improved
#   (objects id/from/to), New (ids) and Removed (objects id/from).
function Compare-Baseline {
    param([System.Collections.IDictionary]$Current, [System.Collections.IDictionary]$Base)
    $reg = @(); $imp = @(); $new = @(); $rem = @()
    foreach ($id in $Current.Keys) {
        if (-not $Base.Contains($id)) { $new += $id; continue }
        $rc = Get-StatusRank $Current[$id]; $rb = Get-StatusRank $Base[$id]
        if ($rc -gt $rb) { $reg += [pscustomobject]@{ id = $id; from = $Base[$id]; to = $Current[$id] } }
        elseif ($rc -lt $rb) { $imp += [pscustomobject]@{ id = $id; from = $Base[$id]; to = $Current[$id] } }
    }
    foreach ($id in $Base.Keys) {
        if (-not $Current.Contains($id)) { $rem += [pscustomobject]@{ id = $id; from = $Base[$id] } }
    }
    [pscustomobject]@{ Regressed = $reg; Improved = $imp; New = $new; Removed = $rem }
}

# ConvertFrom-BaselineText TEXT -> ordered map id -> status, from a previous
#   -Json document or -Jsonl stream. Unknown shapes yield an empty map.
function ConvertFrom-BaselineText {
    param([string]$Text)
    $map = [ordered]@{}
    $objs = @()
    $t = "$Text".Trim()
    if ($t.StartsWith('{') -and $t -match '"results"') {
        $doc = $t | ConvertFrom-Json
        $objs = @($doc.results)
    } else {
        foreach ($l in ($t -split "`r?`n")) { if ($l.Trim()) { $objs += ($l | ConvertFrom-Json) } }
    }
    foreach ($o in $objs) {
        if ($null -eq $o) { continue }
        $id = "$($o.id)"; $st = "$($o.status)"
        if ($id -match '^[a-z0-9-]+$' -and $st -match '^(PASS|WARN|FAIL|NA)$' -and -not $map.Contains($id)) { $map[$id] = $st }
    }
    $map
}

# ===========================================================================
# Result tracking
# ===========================================================================

$script:Results = New-Object System.Collections.Generic.List[object]
$script:IgnoreIds = @()
$script:FailOnIds = @()
$script:MachineOutput = $false
$script:UseColor = $true
$script:ReportWriter = $null
$script:Drift = $null
$script:Pol = @{}

function Write-Console {
    param([string]$Text, [string]$Color)
    if ($script:MachineOutput) { return }
    if ($Color -and $script:UseColor) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
}

function Write-ReportLine {
    param([string]$Text)
    if ($null -ne $script:ReportWriter) { $script:ReportWriter.WriteLine($Text) }
}

function Write-Stdout {
    param([string]$Text)
    # Machine documents go straight to stdout, not the pipeline, so they can
    # never be mixed into the function's return value (the exit code).
    [Console]::Out.WriteLine($Text)
    [Console]::Out.Flush()
}

function Write-Err {
    param([string]$Text)
    [Console]::Error.WriteLine($Text)
}

function Write-Section {
    param([string]$Header)
    Write-Console ''
    Write-Console $Header 'Cyan'
    Write-ReportLine ''
    Write-ReportLine $Header
    Write-ReportLine '================================'
}

function Write-Info {
    param([string]$Label, [string]$Value)
    $v = ConvertTo-SafeText $Value
    Write-Console "${Label}: $v"
    Write-ReportLine "${Label}: $v"
}

# Add-Result ID VERDICT [EVIDENCE]
function Add-Result {
    param([string]$Id, $Verdict, [string]$Evidence = '')
    $meta = $script:CheckMeta[$Id]
    $ignored = $script:IgnoreIds -contains $Id
    $msg = ConvertTo-SafeText $Verdict.Message
    $r = [pscustomobject]@{
        id          = $Id
        test        = $meta.name
        status      = $Verdict.Status
        severity    = $meta.sev
        message     = $msg
        remediation = $meta.rem
        cis         = @($meta.cis)
        evidence    = ConvertTo-SafeText $Evidence
        ignored     = $ignored
    }
    $script:Results.Add($r)
    $label = $r.status; $color = 'Gray'
    switch ($r.status) {
        'PASS' { $color = 'Green' }
        'WARN' { $color = 'Yellow' }
        'FAIL' { $color = 'Red' }
        'NA' { $label = 'N/A' }
    }
    $suffix = ''
    if ($ignored) { $suffix = ' (ignored)' }
    if (-not $script:MachineOutput) {
        if ($script:UseColor) {
            Write-Host "[$label]" -ForegroundColor $color -NoNewline
            Write-Host " $($r.test)" -NoNewline
            Write-Host " - $msg$suffix" -ForegroundColor DarkGray
        } else {
            Write-Host "[$label] $($r.test) - $msg$suffix"
        }
    }
    Write-ReportLine "[$($r.status)] $($r.test) - $msg$suffix"
    Write-ReportLine ''
}

# Add-ThresholdResult ID VALUE WARN FAIL EVIDENCE PASS_MSG WARN_MSG FAIL_MSG
function Add-ThresholdResult {
    param([string]$Id, $Value, [int]$WarnAt, [int]$FailAt, [string]$Evidence, [string]$PassMsg, [string]$WarnMsg, [string]$FailMsg)
    switch (Get-ThresholdStatus $Value $WarnAt $FailAt) {
        'PASS' { Add-Result $Id (New-Verdict PASS $PassMsg) $Evidence }
        'WARN' { Add-Result $Id (New-Verdict WARN $WarnMsg) $Evidence }
        'FAIL' { Add-Result $Id (New-Verdict FAIL $FailMsg) $Evidence }
        default { Add-Result $Id (New-Verdict NA 'Could not measure on this host (required data unavailable)') }
    }
}

function Get-Summary {
    $s = [ordered]@{ pass = 0; warn = 0; fail = 0; not_applicable = 0 }
    foreach ($r in $script:Results) {
        switch ($r.status) { 'PASS' { $s.pass++ } 'WARN' { $s.warn++ } 'FAIL' { $s.fail++ } default { $s.not_applicable++ } }
    }
    $s
}

# Get-ExitCode -> 0/1, honouring -Strict, -Ignore, -FailOn and -FailOnDrift.
function Get-ExitCode {
    param([bool]$StrictMode, [bool]$GateDrift)
    $ec = 0
    foreach ($r in $script:Results) {
        if ($r.ignored) { continue }
        if ($r.status -eq 'FAIL') { $ec = 1 }
        if ($StrictMode -and $r.status -eq 'WARN') { $ec = 1 }
        if (($script:FailOnIds -contains $r.id) -and ($r.status -eq 'FAIL' -or $r.status -eq 'WARN')) { $ec = 1 }
    }
    if ($GateDrift -and $null -ne $script:Drift -and @($script:Drift.Regressed).Count -gt 0) { $ec = 1 }
    $ec
}

# --- serialisers ----------------------------------------------------------

function ConvertTo-ResultJson {
    param($R)
    '{"id":' + (ConvertTo-JsonString $R.id) +
    ',"test":' + (ConvertTo-JsonString $R.test) +
    ',"status":' + (ConvertTo-JsonString $R.status) +
    ',"severity":' + (ConvertTo-JsonString $R.severity) +
    ',"message":' + (ConvertTo-JsonString $R.message) +
    ',"remediation":' + (ConvertTo-JsonString $R.remediation) +
    ',"cis":' + (ConvertTo-JsonArray $R.cis) +
    ',"evidence":' + (ConvertTo-JsonString $R.evidence) +
    ',"ignored":' + ("$($R.ignored)".ToLowerInvariant()) + '}'
}

function ConvertTo-DriftJson {
    param($D, [string]$BaselinePath)
    $t = { param($e) '{"id":' + (ConvertTo-JsonString $e.id) + ',"from":' + (ConvertTo-JsonString $e.from) + ',"to":' + (ConvertTo-JsonString $e.to) + '}' }
    $reg = (@($D.Regressed) | ForEach-Object { & $t $_ }) -join ','
    $imp = (@($D.Improved) | ForEach-Object { & $t $_ }) -join ','
    $rem = (@($D.Removed) | ForEach-Object { '{"id":' + (ConvertTo-JsonString $_.id) + ',"from":' + (ConvertTo-JsonString $_.from) + '}' }) -join ','
    '{ "baseline": ' + (ConvertTo-JsonString $BaselinePath) + ', "regressed": [' + $reg + '], "improved": [' + $imp + '], "new": ' + (ConvertTo-JsonArray @($D.New)) + ', "removed": [' + $rem + '] }'
}

function Get-JsonDocument {
    param([int]$ExitCode, [string]$Timestamp, [string]$HostName, [string]$BaselinePath)
    $s = Get-Summary
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('{')
    [void]$sb.AppendLine('  "tool": { "name": ' + (ConvertTo-JsonString $script:WA_NAME) + ', "version": ' + (ConvertTo-JsonString $script:WA_VERSION) + ', "commit": ' + (ConvertTo-JsonString $script:WA_COMMIT) + ' },')
    [void]$sb.AppendLine('  "timestamp": ' + (ConvertTo-JsonString $Timestamp) + ',')
    [void]$sb.AppendLine('  "hostname": ' + (ConvertTo-JsonString $HostName) + ',')
    [void]$sb.AppendLine(('  "summary": {{ "pass": {0}, "warn": {1}, "fail": {2}, "not_applicable": {3} }},' -f $s.pass, $s.warn, $s.fail, $s.not_applicable))
    [void]$sb.AppendLine(('  "exit_code": {0},' -f $ExitCode))
    if ($null -ne $script:Drift) { [void]$sb.AppendLine('  "drift": ' + (ConvertTo-DriftJson $script:Drift $BaselinePath) + ',') }
    [void]$sb.AppendLine('  "results": [')
    $n = $script:Results.Count
    for ($i = 0; $i -lt $n; $i++) {
        $sep = ','
        if ($i -eq $n - 1) { $sep = '' }
        [void]$sb.AppendLine('    ' + (ConvertTo-ResultJson $script:Results[$i]) + $sep)
    }
    [void]$sb.AppendLine('  ]')
    [void]$sb.Append('}')
    $sb.ToString()
}

function Get-JsonlDocument {
    param([string]$Timestamp, [string]$HostName)
    $prefix = '{"hostname":' + (ConvertTo-JsonString $HostName) + ',"timestamp":' + (ConvertTo-JsonString $Timestamp) + ','
    ($script:Results | ForEach-Object { $prefix + (ConvertTo-ResultJson $_).Substring(1) }) -join "`n"
}

function Get-SarifLevel { param([string]$Status) switch ($Status) { 'FAIL' { 'error' } 'WARN' { 'warning' } 'PASS' { 'note' } default { 'none' } } }
function Get-SarifSeverity { param([string]$Sev) switch ($Sev) { 'critical' { '9.5' } 'high' { '8.0' } 'medium' { '5.0' } 'low' { '3.0' } default { '1.0' } } }

function Get-SarifDocument {
    $rules = New-Object System.Collections.Generic.List[string]
    $results = New-Object System.Collections.Generic.List[string]
    foreach ($r in $script:Results) {
        $rules.Add('          {"id":' + (ConvertTo-JsonString $r.id) + ',"name":' + (ConvertTo-JsonString $r.test) +
            ',"shortDescription":{"text":' + (ConvertTo-JsonString $r.remediation) + '},"helpUri":' + (ConvertTo-JsonString $script:WA_URL) +
            ',"properties":{"severity":' + (ConvertTo-JsonString $r.severity) + ',"security-severity":"' + (Get-SarifSeverity $r.severity) + '"}}')
        $supp = ''
        if ($r.ignored) { $supp = ',"suppressions":[{"kind":"external"}]' }
        $results.Add('        {"ruleId":' + (ConvertTo-JsonString $r.id) + ',"level":"' + (Get-SarifLevel $r.status) + '","message":{"text":' + (ConvertTo-JsonString $r.message) + '}' + $supp + '}')
    }
    @(
        '{'
        '  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",'
        '  "version": "2.1.0",'
        '  "runs": ['
        '    {'
        '      "tool": { "driver": {'
        '        "name": ' + (ConvertTo-JsonString $script:WA_NAME) + ','
        '        "version": ' + (ConvertTo-JsonString $script:WA_VERSION) + ','
        '        "informationUri": ' + (ConvertTo-JsonString $script:WA_URL) + ','
        '        "rules": ['
        ($rules -join ",`n")
        '        ]'
        '      } },'
        '      "results": ['
        ($results -join ",`n")
        '      ]'
        '    }'
        '  ]'
        '}'
    ) -join "`n"
}

function Get-MarkdownDocument {
    param([string]$Timestamp, [string]$HostName, [string]$BaselinePath)
    $s = Get-Summary
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add('# Windows Server Security Audit'); $out.Add('')
    $out.Add('- **Host:** ' + (ConvertTo-MarkdownText $HostName))
    $out.Add('- **Generated:** ' + $Timestamp)
    $out.Add("- **Tool:** $($script:WA_NAME) $($script:WA_VERSION) ($($script:WA_COMMIT))")
    $out.Add(('- **Summary:** PASS {0} / WARN {1} / FAIL {2} / NA {3}' -f $s.pass, $s.warn, $s.fail, $s.not_applicable)); $out.Add('')
    $out.Add('| Status | Severity | Check | Finding | CIS | Remediation |')
    $out.Add('|--------|----------|-------|---------|-----|-------------|')
    foreach ($r in $script:Results) {
        $st = $r.status
        if ($r.ignored) { $st += ' (ignored)' }
        $cis = '-'
        if (@($r.cis).Count -gt 0) { $cis = (@($r.cis) -join ' ') }
        $out.Add(('| {0} | {1} | {2} | {3} | {4} | {5} |' -f $st, $r.severity, (ConvertTo-MarkdownText $r.test), (ConvertTo-MarkdownText $r.message), (ConvertTo-MarkdownText $cis), (ConvertTo-MarkdownText $r.remediation)))
    }
    if ($null -ne $script:Drift) {
        $d = $script:Drift
        $out.Add(''); $out.Add('## Drift vs baseline'); $out.Add('')
        $out.Add('- Baseline: `' + (ConvertTo-MarkdownText $BaselinePath) + '`')
        $out.Add(('- Regressed: {0} / Improved: {1} / New: {2} / Removed: {3}' -f @($d.Regressed).Count, @($d.Improved).Count, @($d.New).Count, @($d.Removed).Count)); $out.Add('')
        foreach ($e in @($d.Regressed)) { $out.Add("- **regressed** ``$($e.id)``: $($e.from) -> $($e.to)") }
        foreach ($e in @($d.Improved)) { $out.Add("- improved ``$($e.id)``: $($e.from) -> $($e.to)") }
    }
    ($out -join "`n") + "`n"
}

function Get-HtmlDocument {
    param([string]$Timestamp, [string]$HostName)
    $s = Get-Summary
    $h = ConvertTo-HtmlText $HostName
    $rows = foreach ($r in $script:Results) {
        $ign = ''
        if ($r.ignored) { $ign = ' (ignored)' }
        $cis = '-'
        if (@($r.cis).Count -gt 0) { $cis = (@($r.cis) -join ' ') }
        '<tr><td class="{0}">{0}{1}</td><td class="sev">{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td></tr>' -f $r.status, $ign, (ConvertTo-HtmlText $r.severity), (ConvertTo-HtmlText $r.test), (ConvertTo-HtmlText $r.message), (ConvertTo-HtmlText $cis), (ConvertTo-HtmlText $r.remediation)
    }
    '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    "<title>Windows Server Security Audit &mdash; $h</title>" +
    '<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1a1a1a}' +
    'table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top}' +
    'th{background:#f4f4f4}.PASS{color:#137333}.WARN{color:#a56100}.FAIL{color:#b00020;font-weight:600}.NA{color:#666}' +
    '.sev{text-transform:capitalize}.muted{color:#666}</style></head><body>' +
    '<h1>Windows Server Security Audit</h1>' +
    ('<p class="muted">Host <b>{0}</b> &middot; {1} &middot; {2} {3} ({4})</p>' -f $h, $Timestamp, $script:WA_NAME, (ConvertTo-HtmlText $script:WA_VERSION), (ConvertTo-HtmlText $script:WA_COMMIT)) +
    ('<p>Summary: <span class="PASS">PASS {0}</span> &middot; <span class="WARN">WARN {1}</span> &middot; <span class="FAIL">FAIL {2}</span> &middot; <span class="NA">NA {3}</span></p>' -f $s.pass, $s.warn, $s.fail, $s.not_applicable) +
    '<table><thead><tr><th>Status</th><th>Severity</th><th>Check</th><th>Finding</th><th>CIS</th><th>Remediation</th></tr></thead><tbody>' +
    ($rows -join '') + '</tbody></table></body></html>'
}

# ===========================================================================
# Host access helpers. Everything below touches the machine.
# ===========================================================================

function Test-IsWindowsHost {
    if ($PSVersionTable.PSEdition -eq 'Desktop') { return $true }
    $v = Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue
    return [bool]$v
}

function Test-IsElevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-System32Path {
    # Resolved from the OS, not PATH or %SystemRoot%, so a poisoned environment
    # cannot redirect auditpol.exe / secedit.exe to an attacker binary.
    [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch { return $null }
}

function Test-RegKey {
    param([string]$Path)
    try { return [bool](Test-Path -LiteralPath $Path -ErrorAction Stop) } catch { return $false }
}

# First non-null of a policy value and a local value (policy wins).
function Get-PolicyOrLocal {
    param([string]$PolicyPath, [string]$LocalPath, [string]$Name)
    $p = Get-RegValue $PolicyPath $Name
    if ($null -ne $p) { return $p }
    Get-RegValue $LocalPath $Name
}

function Get-CimSafe {
    param([string]$Class, [string]$Filter)
    try {
        if ($Filter) { return @(Get-CimInstance -ClassName $Class -Filter $Filter -ErrorAction Stop -Verbose:$false) }
        return @(Get-CimInstance -ClassName $Class -ErrorAction Stop -Verbose:$false)
    } catch { return $null }
}

function Get-AceList {
    param($Acl)
    $out = @()
    foreach ($a in $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        # Inherit-only ACEs (e.g. C:\ granting Authenticated Users Modify on
        # *children*) do not apply to the object itself.
        if ($a.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        $out += [pscustomobject]@{ Sid = $a.IdentityReference.Value; Allow = ($a.AccessControlType -eq 'Allow'); Mask = [int64][int]$a.FileSystemRights }
    }
    $out
}

function Get-CurrentUserSid { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }

# Assert-TrustedFile PATH LABEL
#   Policy and baseline files steer the verdict. Refuse anything that is not a
#   plain regular file (directories, reparse points, devices), anything over
#   1 MiB, anything a broad group can write, and - when elevated - anything not
#   owned by Administrators, SYSTEM, TrustedInstaller or the current user.
function Assert-TrustedFile {
    param([string]$Path, [string]$Label)
    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { $item = $null }
    if ($null -eq $item -or $item.PSIsContainer) { throw "$Label must be a readable regular file: $Path" }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "refusing $Label that is a symlink or reparse point: $Path" }
    if ($item.Length -gt 1MB) { throw "refusing $Label larger than 1 MiB: $Path" }
    $acl = Get-Acl -LiteralPath $item.FullName
    if (Test-BroadWriteAce (Get-AceList $acl)) { throw "refusing $Label writable by non-administrators: $Path" }
    if (Test-IsElevated) {
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $ok = @($script:SID_ADMINS, $script:SID_SYSTEM, $script:SID_TRUSTEDINSTALLER, (Get-CurrentUserSid))
        if ($ok -notcontains $owner) { throw "running elevated but $Label is not owned by an administrator: $Path" }
    }
    $item.FullName
}

# Open-ReportFile PATH -> StreamWriter
#   Created with CreateNew (fails if anything, including a link, exists at the
#   path) and an explicit protected ACL (SYSTEM, Administrators and the current
#   user only) applied at creation, so there is no window where the file is
#   readable by others. Refuses reparse-point parents and parents that broad
#   groups can create files in.
function Open-ReportFile {
    param([string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    $parent = [IO.Path]::GetDirectoryName($full)
    $leaf = [IO.Path]::GetFileName($full)
    if (-not $leaf) { throw "output path is a directory: $Path" }
    if (-not [IO.Directory]::Exists($parent)) { throw "output parent directory does not exist: $parent" }
    $pi = Get-Item -LiteralPath $parent -Force
    if ($pi.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "refusing to write into a junction or symlinked directory: $parent" }
    # 0x2 = CreateFiles on a directory. Users/Everyone being able to create
    # files next to the report could pre-plant a link at the report path.
    if (Test-BroadWriteAce (Get-AceList (Get-Acl -LiteralPath $parent)) 0x2) {
        throw "refusing to write into a directory where non-administrators can create files: $parent (use -Output in an admin-only folder, or -NoReport)"
    }
    # GetFileSystemEntries also lists dangling links, which Test-Path misses.
    if (@([IO.Directory]::GetFileSystemEntries($parent, $leaf)).Count -gt 0) { throw "refusing to overwrite existing output path: $full" }

    $sec = New-Object Security.AccessControl.FileSecurity
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($script:SID_SYSTEM, $script:SID_ADMINS, (Get-CurrentUserSid)) | Select-Object -Unique) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'Allow')
        $sec.AddAccessRule($rule)
    }
    $rights = [Security.AccessControl.FileSystemRights]::Write
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $fs = New-Object IO.FileStream($full, [IO.FileMode]::CreateNew, $rights, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $sec)
    } else {
        $fs = [IO.FileSystemAclExtensions]::Create((New-Object IO.FileInfo $full), [IO.FileMode]::CreateNew, $rights, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, $sec)
    }
    New-Object IO.StreamWriter($fs, (New-Object Text.UTF8Encoding $false))
}

# ===========================================================================
# Live checks. Each gathers host state and hands it to a pure evaluator.
# ===========================================================================

$script:ServiceCache = $null
function Get-ServiceList {
    if ($null -eq $script:ServiceCache) {
        $s = Get-CimSafe Win32_Service
        if ($null -eq $s) { $s = @() }
        $script:ServiceCache = $s
    }
    $script:ServiceCache
}
function Get-ServiceInfo {
    param([string]$Name)
    Get-ServiceList | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
}

function Invoke-CheckPendingReboot {
    $reasons = @()
    if (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'component servicing' }
    if (Test-RegKey 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update' }
    Add-Result 'pending-reboot' (Get-VerdictPendingReboot $reasons) ("reasons=" + ($reasons -join ','))
}

function Invoke-CheckRdp {
    $tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $tsKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $rdpTcp = "$tsKey\WinStations\RDP-Tcp"
    $deny = Get-PolicyOrLocal $tsPol $tsKey 'fDenyTSConnections'
    $enabled = ("$deny" -eq '0')
    $nla = Get-PolicyOrLocal $tsPol $rdpTcp 'UserAuthentication'
    $layer = Get-PolicyOrLocal $tsPol $rdpTcp 'SecurityLayer'
    $port = Get-RegValue $rdpTcp 'PortNumber'
    Add-Result 'rdp-nla' (Get-VerdictRdpNla $enabled $nla) "fDenyTSConnections=$deny UserAuthentication=$nla"
    Add-Result 'rdp-security-layer' (Get-VerdictRdpSecurityLayer $enabled $layer) "SecurityLayer=$layer"
    Add-Result 'rdp-port' (Get-VerdictRdpPort $enabled $port) "PortNumber=$port"
}

function Invoke-CheckOpenSsh {
    param([bool]$Elevated)
    $svc = Get-ServiceInfo 'sshd'
    if ($null -eq $svc) {
        Add-Result 'openssh-password-auth' (New-Verdict NA 'OpenSSH Server is not installed')
        return
    }
    $exe = ("$($svc.PathName)" -replace '^"([^"]+)".*$', '$1') -replace '\s+-.*$', ''
    $lines = $null
    if ($Elevated -and $exe -and (Test-Path -LiteralPath $exe)) {
        try {
            $lines = @(& $exe -T 2>$null)
            if ($LASTEXITCODE -ne 0) { $lines = $null }
        } catch { $lines = $null }
    }
    if ($null -ne $lines -and $lines.Count -gt 0) {
        $v = Get-SshdOption $lines 'passwordauthentication' 'yes'
        Add-Result 'openssh-password-auth' (Get-VerdictSshPassword $v) "PasswordAuthentication=$v (sshd -T)"
        return
    }
    $cfg = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'ssh\sshd_config'
    try { $cl = @(Get-Content -LiteralPath $cfg -ErrorAction Stop) } catch { $cl = $null }
    if ($null -eq $cl) {
        Add-Result 'openssh-password-auth' (New-Verdict WARN 'OpenSSH Server is installed but its configuration could not be read (run elevated)')
        return
    }
    $v = Get-SshdConfigFallback $cl 'PasswordAuthentication' 'yes'
    Add-Result 'openssh-password-auth' (Get-VerdictUnverified (Get-VerdictSshPassword $v)) "PasswordAuthentication=$v (sshd_config)"
}

function Invoke-CheckFirewall {
    $profiles = @()
    try {
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            $profiles += [pscustomobject]@{ Name = "$($p.Name)"; Enabled = ("$($p.Enabled)" -eq 'True'); Inbound = "$($p.DefaultInboundAction)" }
        }
    } catch { $profiles = @() }
    $ev = ($profiles | ForEach-Object { "$($_.Name):enabled=$($_.Enabled),inbound=$($_.Inbound)" }) -join ' '
    Add-Result 'firewall' (Get-VerdictFirewall $profiles) $ev
}

function Invoke-CheckPatching {
    param([int]$PatchWarn, [int]$PatchFail)
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $noAuto = Get-RegValue $au 'NoAutoUpdate'
    $opt = Get-RegValue $au 'AUOptions'
    $wsus = ("$(Get-RegValue $au 'UseWUServer')" -eq '1')
    $wu = Get-ServiceInfo 'wuauserv'
    $disabled = ($null -ne $wu -and "$($wu.StartMode)" -eq 'Disabled')
    Add-Result 'auto-updates' (Get-VerdictAutoUpdate $noAuto $opt $disabled $wsus) "NoAutoUpdate=$noAuto AUOptions=$opt UseWUServer=$wsus wuauserv=$(if ($wu) { $wu.StartMode } else { 'missing' })"

    # Pending updates from the local agent cache (Online=$false: no network).
    $sec = $null; $all = $null; $age = $null; $kbs = @(); $wuErr = ''
    try {
        $last = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastSearchSuccessDate
        if ($last -and ([datetime]$last).Year -gt 2000) { $age = [int][math]::Floor(((Get-Date).ToUniversalTime() - ([datetime]$last)).TotalDays) }
    } catch { $age = $null }
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $searcher.Online = $false
        $res = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $sec = 0; $all = 0
        $secCats = @('0FA1201D-4330-4FA8-8AE9-B877473B6441', 'E6CF1350-C01B-414D-A61F-263D14D133B4')
        foreach ($u in $res.Updates) {
            $all++
            $isSec = [bool]$u.MsrcSeverity
            foreach ($c in $u.Categories) { if ($secCats -contains "$($c.CategoryID)".ToUpperInvariant()) { $isSec = $true } }
            if ($isSec) { $sec++; foreach ($kb in $u.KBArticleIDs) { $kbs += "KB$kb" } }
        }
    } catch {
        $sec = $null; $all = $null
        $wuErr = ' error=0x{0:X8}' -f $_.Exception.HResult
    }
    Add-Result 'system-updates' (Get-VerdictPendingUpdate $sec $all $age) ("security=$sec total=$all last_scan_days=$age kbs=" + (($kbs | Select-Object -First 10) -join ',') + $wuErr)

    # Days since the newest installed hotfix.
    $newest = $null; $kb = ''
    try {
        foreach ($h in @(Get-HotFix -ErrorAction Stop)) {
            $d = $null
            try { $d = [datetime]$h.InstalledOn } catch { $d = $null }
            if ($d -and ($null -eq $newest -or $d -gt $newest)) { $newest = $d; $kb = $h.HotFixID }
        }
    } catch { $newest = $null }
    $days = $null
    if ($newest) { $days = [int][math]::Floor(((Get-Date) - $newest).TotalDays) }
    Add-ThresholdResult 'patch-age' $days $PatchWarn $PatchFail "newest=$kb installed_days_ago=$days" `
        "Newest update ($kb) installed $days day(s) ago" `
        "Newest update ($kb) is $days days old - a monthly cumulative update is probably missing" `
        "Newest update ($kb) is $days days old - the server is not being patched"
}

function Get-SecurityPolicySetting {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("wsa-" + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        & (Join-Path (Get-System32Path) 'secedit.exe') /export /cfg $tmp /areas SECURITYPOLICY /quiet 2>$null | Out-Null
        if (-not (Test-Path -LiteralPath $tmp)) { return @{} }
        return ConvertFrom-SecEditInf @(Get-Content -LiteralPath $tmp -Encoding Unicode)
    } catch {
        return @{}
    } finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-CheckAccountPolicy {
    param([bool]$Elevated)
    $pol = @{}
    if ($Elevated) { $pol = Get-SecurityPolicySetting }
    $lock = $null; $min = $null; $cx = $null
    if ($pol.ContainsKey('LockoutBadCount')) { $lock = $pol['LockoutBadCount'] }
    if ($pol.ContainsKey('MinimumPasswordLength')) { $min = $pol['MinimumPasswordLength'] }
    if ($pol.ContainsKey('PasswordComplexity')) { $cx = $pol['PasswordComplexity'] }
    Add-Result 'account-lockout' (Get-VerdictLockout $lock) "LockoutBadCount=$lock"
    Add-Result 'password-policy' (Get-VerdictPasswordPolicy $min $cx) "MinimumPasswordLength=$min PasswordComplexity=$cx"
}

function Invoke-CheckSecurityLog {
    param([int]$Warn, [int]$Fail)
    try {
        $null = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
        Add-Result 'security-log' (New-Verdict PASS 'Security event log is readable')
    } catch {
        if ("$($_.FullyQualifiedErrorId)" -match 'NoMatchingEventsFound') {
            Add-Result 'security-log' (New-Verdict WARN 'Security event log is empty - was it cleared?')
        } else {
            Add-Result 'security-log' (New-Verdict WARN 'Security event log is not readable (run elevated)')
            Add-Result 'failed-logins' (New-Verdict NA 'No readable Security log to count failed logins')
            return
        }
    }
    # Bounded: never read more than enough events to prove FAIL.
    $cap = [math]::Max($Fail, 1) * 10
    $count = 0
    try {
        $count = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) } -MaxEvents $cap -ErrorAction Stop).Count
    } catch {
        if ("$($_.FullyQualifiedErrorId)" -notmatch 'NoMatchingEventsFound') { $count = $null }
    }
    $shown = "$count"
    if ($null -ne $count -and $count -ge $cap) { $shown = "$cap+" }
    Add-ThresholdResult 'failed-logins' $count $Warn $Fail "event4625_24h=$shown" `
        "$shown failed logon(s) in the last 24h" `
        "$shown failed logons in the last 24h - investigate sources" `
        "$shown failed logons in the last 24h - likely brute force; restrict RDP/SMB exposure"
}

function Invoke-CheckService {
    param([int]$Warn, [int]$Fail)
    $list = @(Get-ServiceList)
    $n = $null
    if ($list.Count -gt 0) { $n = @($list | Where-Object { $_.State -eq 'Running' }).Count }
    Add-ThresholdResult 'running-services' $n $Warn $Fail "running=$n" `
        "$n services running" "$n services running - review for unneeded services" "$n services running - reduce the attack surface"

    $unq = @($list | Where-Object { Test-UnquotedServicePath $_.PathName } | ForEach-Object { $_.Name })
    if ($list.Count -eq 0) { Add-Result 'unquoted-service-paths' (New-Verdict NA 'Service list could not be read') }
    else { Add-Result 'unquoted-service-paths' (Get-VerdictUnquoted $unq) ("services=" + ($unq -join ',')) }

    $sp = Get-ServiceInfo 'Spooler'
    $state = $null; $mode = $null
    if ($sp) { $state = $sp.State; $mode = $sp.StartMode }
    if ($list.Count -eq 0) { Add-Result 'print-spooler' (New-Verdict NA 'Service list could not be read') }
    else { Add-Result 'print-spooler' (Get-VerdictSpooler $state $mode) "state=$state start=$mode" }
}

function Invoke-CheckPort {
    param([int]$Warn, [int]$Fail)
    try {
        $entries = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress, LocalPort)
    } catch {
        Add-Result 'port-security' (New-Verdict NA 'Listening ports could not be read (NetTCPIP module unavailable)')
        return
    }
    $sum = Get-PublicPortSummary $entries
    $n = @($sum.Ports).Count
    $list = (@($sum.Ports) -join ' ')
    Add-ThresholdResult 'port-security' $n $Warn $Fail "public_tcp_ports=$list dynamic_range_listeners=$($sum.Dynamic)" `
        "$n non-loopback TCP port(s) listening: $list" `
        "$n non-loopback TCP ports listening: $list - make sure the firewall restricts them" `
        "$n non-loopback TCP ports listening: $list - reduce exposure"
}

function Invoke-CheckResource {
    param($P)
    $sysDrive = [IO.Path]::GetPathRoot([Environment]::SystemDirectory).TrimEnd('\')
    $disk = Get-CimSafe Win32_LogicalDisk "DeviceID='$sysDrive'"
    $dp = $null
    if ($disk -and $disk[0].Size -gt 0) { $dp = [int][math]::Round(100 - ($disk[0].FreeSpace / $disk[0].Size * 100)) }
    Add-ThresholdResult 'disk-usage' $dp $P.DISK_WARN $P.DISK_FAIL "drive=$sysDrive usage=$dp%" `
        "$sysDrive is $dp% used" "$sysDrive is $dp% used - plan to free space" "$sysDrive is $dp% used - free space now"

    $os = Get-CimSafe Win32_OperatingSystem
    $mp = $null
    if ($os -and $os[0].TotalVisibleMemorySize -gt 0) { $mp = [int][math]::Round(100 - ($os[0].FreePhysicalMemory / $os[0].TotalVisibleMemorySize * 100)) }
    Add-ThresholdResult 'memory-usage' $mp $P.MEM_WARN $P.MEM_FAIL "usage=$mp%" `
        "Memory $mp% used" "Memory $mp% used" "Memory $mp% used - the server is under memory pressure"

    $cpu = Get-CimSafe Win32_Processor
    $cp = $null
    if ($cpu) {
        $vals = @($cpu | Where-Object { $null -ne $_.LoadPercentage } | ForEach-Object { [int]$_.LoadPercentage })
        if ($vals.Count -gt 0) { $cp = [int][math]::Round(($vals | Measure-Object -Average).Average) }
    }
    Add-ThresholdResult 'cpu-usage' $cp $P.CPU_WARN $P.CPU_FAIL "usage=$cp%" `
        "CPU $cp% used" "CPU $cp% used" "CPU $cp% used - sustained high load"
}

# Advanced audit subcategories (GUIDs are locale independent).
$script:RequiredAudit = [ordered]@{
    '{0CCE923F-69AE-11D9-BED3-505054503030}' = @{ name = 'Credential Validation'; mask = 3 }
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = @{ name = 'Logon'; mask = 3 }
    '{0CCE921B-69AE-11D9-BED3-505054503030}' = @{ name = 'Special Logon'; mask = 1 }
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = @{ name = 'User Account Management'; mask = 3 }
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = @{ name = 'Security Group Management'; mask = 1 }
    '{0CCE922F-69AE-11D9-BED3-505054503030}' = @{ name = 'Audit Policy Change'; mask = 1 }
}

function Invoke-CheckAuditPolicy {
    param([bool]$Elevated)
    $settings = @{}
    if ($Elevated) {
        # `auditpol /backup` writes the effective advanced audit policy as CSV
        # with a numeric "Setting Value" column (0-3); `/get /r` has only the
        # localised text. Required subcategories are picked out by GUID.
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ("wsa-" + [guid]::NewGuid().ToString('N') + '.csv')
        try {
            $null = & (Join-Path (Get-System32Path) 'auditpol.exe') /backup "/file:$tmp" 2>$null
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $tmp)) { $settings = ConvertFrom-AuditPolCsv @(Get-Content -LiteralPath $tmp) }
        } catch {
            $settings = @{}
        } finally {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    }
    $ev = ($script:RequiredAudit.Keys | ForEach-Object { "$($script:RequiredAudit[$_].name -replace ' ', '')=$(if ($settings.ContainsKey($_)) { $settings[$_] } else { '?' })" }) -join ' '
    Add-Result 'audit-policy' (Get-VerdictAuditPolicy $settings $script:RequiredAudit) $ev

    $sbl = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    Add-Result 'powershell-logging' (Get-VerdictScriptBlockLogging $sbl) "EnableScriptBlockLogging=$sbl"
}

function Invoke-CheckSmb {
    $smb1 = $null; $sign = $null
    try {
        $c = Get-SmbServerConfiguration -ErrorAction Stop
        $smb1 = [bool]$c.EnableSMB1Protocol
        $sign = [bool]$c.RequireSecuritySignature
    } catch {
        $lp = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
        $r1 = Get-RegValue $lp 'SMB1'
        if ($null -ne $r1) { $smb1 = ("$r1" -ne '0') }
        $rs = Get-RegValue $lp 'RequireSecuritySignature'
        if ($null -ne $rs) { $sign = ("$rs" -eq '1') }
    }
    Add-Result 'smb1' (Get-VerdictSmb1 $smb1) "EnableSMB1Protocol=$smb1"
    Add-Result 'smb-signing' (Get-VerdictSmbSigning $sign) "RequireSecuritySignature=$sign"
}

function Get-LocalAccountBySidSuffix {
    param([object[]]$Users, [string]$Suffix)
    $Users | Where-Object { "$($_.SID)" -match ('^S-1-5-21-.*-' + $Suffix + '$') } | Select-Object -First 1
}

function Invoke-CheckAccount {
    param([int]$Warn, [int]$Fail)
    $users = Get-CimSafe Win32_UserAccount 'LocalAccount=True'
    $guest = $null; $admin = $null
    if ($users) {
        $guest = Get-LocalAccountBySidSuffix $users '501'
        $admin = Get-LocalAccountBySidSuffix $users '500'
    }
    $gd = $null; if ($guest) { $gd = [bool]$guest.Disabled }
    $ad = $null; $an = ''; if ($admin) { $ad = [bool]$admin.Disabled; $an = "$($admin.Name)" }
    Add-Result 'guest-account' (Get-VerdictGuest $gd) "disabled=$gd"
    Add-Result 'builtin-admin' (Get-VerdictBuiltinAdmin $ad $an) "name=$an disabled=$ad"

    $members = $null
    try {
        $gname = (New-Object Security.Principal.SecurityIdentifier $script:SID_ADMINS).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        $grp = [ADSI]"WinNT://./$gname,group"
        $members = @($grp.Invoke('Members') | ForEach-Object {
                $p = $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null)
                $parts = @(("$p" -replace '^WinNT://', '').Split('/'))
                ($parts | Select-Object -Last 2) -join '\'
            })
    } catch { $members = $null }
    $n = $null; if ($null -ne $members) { $n = $members.Count }
    $names = ''; if ($members) { $names = ($members -join ', ') }
    Add-ThresholdResult 'local-admins' $n $Warn $Fail "members=$names" `
        "$n member(s) in local Administrators: $names" `
        "$n members in local Administrators: $names - review" `
        "$n members in local Administrators: $names - too many administrators"
}

function Invoke-CheckDefender {
    param([int]$Warn, [int]$Fail)
    $present = $false; $av = $null; $rt = $null; $age = $null; $mode = ''
    try {
        $s = Get-MpComputerStatus -ErrorAction Stop
        $present = [bool]$s.AMServiceEnabled -or [bool]$s.AntivirusEnabled
        $av = $s.AntivirusEnabled; $rt = $s.RealTimeProtectionEnabled; $age = $s.AntivirusSignatureAge
        if ($s.PSObject.Properties['AMRunningMode']) { $mode = "$($s.AMRunningMode)" }
        if (-not $present -and $mode) { $present = $true }
    } catch { $present = $false }
    # Third-party AV registered with Security Center (absent on Windows Server).
    $wsc = @()
    try {
        $wsc = @(ConvertFrom-WscAntivirus @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop))
    } catch { $wsc = @() }
    $wscEv = 'none'
    if ($wsc.Count -gt 0) {
        $wscEv = ($wsc | ForEach-Object { '{0}:{1}:{2}' -f $_.Name, $(if ($_.Enabled) { 'on' } else { 'off' }), $(if ($_.UpToDate) { 'current' } else { 'outdated' }) }) -join ','
    }
    Add-Result 'defender' (Get-VerdictDefender $present $av $rt $age $mode $Warn $Fail $wsc) "present=$present av=$av realtime=$rt sig_age_days=$age mode=$mode wsc_av=$wscEv"
}

function Invoke-CheckCredentialProtection {
    $wd = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    Add-Result 'wdigest' (Get-VerdictWDigest $wd) "UseLogonCredential=$wd"
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $ppl = Get-RegValue $lsa 'RunAsPPL'
    Add-Result 'lsa-protection' (Get-VerdictLsaProtection $ppl) "RunAsPPL=$ppl"
    $sysPol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lua = Get-RegValue $sysPol 'EnableLUA'
    $cpa = Get-RegValue $sysPol 'ConsentPromptBehaviorAdmin'
    Add-Result 'uac' (Get-VerdictUac $lua $cpa) "EnableLUA=$lua ConsentPromptBehaviorAdmin=$cpa"
    $lm = Get-RegValue $lsa 'LmCompatibilityLevel'
    Add-Result 'ntlm-level' (Get-VerdictNtlm $lm) "LmCompatibilityLevel=$lm"
}

function Invoke-CheckWinRm {
    $svc = Get-ServiceInfo 'WinRM'
    $running = ($null -ne $svc -and $svc.State -eq 'Running')
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
    $unenc = Get-RegValue $pol 'AllowUnencryptedTraffic'
    $basic = Get-RegValue $pol 'AllowBasic'
    if ($running) {
        if ($null -eq $unenc) { try { $unenc = (Get-Item -LiteralPath 'WSMan:\localhost\Service\AllowUnencrypted' -ErrorAction Stop).Value } catch { $unenc = $null } }
        if ($null -eq $basic) { try { $basic = (Get-Item -LiteralPath 'WSMan:\localhost\Service\Auth\Basic' -ErrorAction Stop).Value } catch { $basic = $null } }
    }
    Add-Result 'winrm-security' (Get-VerdictWinRm $running $unenc $basic) "running=$running AllowUnencrypted=$unenc Basic=$basic"
}

function Invoke-CheckProtocol {
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $state = @{}
    foreach ($p in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1') {
        $e = Get-RegValue "$base\$p\Server" 'Enabled'
        if ($null -eq $e) { $state[$p] = 'default' }
        elseif ("$e" -eq '0') { $state[$p] = 'disabled' }
        else { $state[$p] = 'enabled' }
    }
    $ev = ($state.Keys | Sort-Object | ForEach-Object { "$($_ -replace ' ', '')=$($state[$_])" }) -join ' '
    Add-Result 'tls-legacy' (Get-VerdictTlsLegacy $state) $ev
    $mc = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
    Add-Result 'llmnr' (Get-VerdictLlmnr $mc) "EnableMulticast=$mc"
}

# ===========================================================================
# Optional side effects: public IP, webhook, remediation.
# ===========================================================================

function Enable-Tls12 {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { Write-Verbose 'TLS 1.2 flag not available' }
}

function Get-PublicIpAddress {
    Enable-Tls12
    try {
        $ip = "$(Invoke-RestMethod -Uri 'https://api.ipify.org' -TimeoutSec 5 -UseBasicParsing -ErrorAction Stop)".Trim()
        if ($ip -match '^[0-9a-fA-F:.]{2,45}$') { return $ip }
    } catch { Write-Verbose 'public IP lookup failed' }
    'unavailable'
}

# The body is deliberately minimal: tool, hostname, summary and the WARN/FAIL
# findings (id, status, severity, message). No evidence, ports or accounts.
function Get-WebhookPayload {
    param([string]$HostName, [string]$Timestamp)
    $s = Get-Summary
    $f = ($script:Results | Where-Object { $_.status -eq 'WARN' -or $_.status -eq 'FAIL' } | ForEach-Object {
            '{"id":' + (ConvertTo-JsonString $_.id) + ',"status":' + (ConvertTo-JsonString $_.status) + ',"severity":' + (ConvertTo-JsonString $_.severity) + ',"message":' + (ConvertTo-JsonString $_.message) + '}'
        }) -join ','
    '{"tool":' + (ConvertTo-JsonString $script:WA_NAME) + ',"version":' + (ConvertTo-JsonString $script:WA_VERSION) +
    ',"hostname":' + (ConvertTo-JsonString $HostName) + ',"timestamp":' + (ConvertTo-JsonString $Timestamp) +
    (',"summary":{{"pass":{0},"warn":{1},"fail":{2},"not_applicable":{3}}}' -f $s.pass, $s.warn, $s.fail, $s.not_applicable) +
    ',"findings":[' + $f + ']}'
}

function Send-Webhook {
    param([string]$Url, [string]$Body)
    Enable-Tls12
    try {
        $null = Invoke-RestMethod -Uri $Url -Method Post -ContentType 'application/json' -Body ([Text.Encoding]::UTF8.GetBytes($Body)) -TimeoutSec 10 -UseBasicParsing -ErrorAction Stop
        Write-Err 'webhook: delivered'
    } catch {
        # Never echo the URL: it usually embeds a token.
        Write-Err 'webhook: delivery failed (the audit result is unaffected)'
    }
}

# Get-RemediationPlan ID -> human description of the allowlisted fix.
function Get-RemediationPlan {
    param([string]$Id)
    switch ($Id) {
        'smb1' { 'Set-SmbServerConfiguration -EnableSMB1Protocol $false' }
        'wdigest' { 'Set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential = 0' }
        'guest-account' { 'Disable the built-in Guest account (RID 501)' }
        'rdp-nla' { 'Set HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication = 1 (existing sessions are not affected; clients must support NLA/CredSSP)' }
        default { '' }
    }
}

# Get-RemediationBlocker ID ELEVATED -> reason the fix must not run, or $null.
function Get-RemediationBlocker {
    param([string]$Id, [bool]$Elevated)
    if (-not $Elevated) { return 'not elevated' }
    if ($Id -eq 'rdp-nla') {
        $p = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication'
        if ($null -ne $p) { return 'NLA is set by Group Policy; change the GPO instead' }
    }
    if ($Id -eq 'wdigest') {
        if (-not (Test-RegKey 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest')) { return 'WDigest key not present' }
    }
    $null
}

# Set a DWORD, confirm it reads back, roll back to the previous value if not.
function Invoke-RegistryFix {
    param([string]$Path, [string]$Name, [int]$Value)
    $prev = Get-RegValue $Path $Name
    Write-Err ("  backup: {0}\{1} was {2}" -f $Path, $Name, $(if ($null -eq $prev) { '<absent>' } else { $prev }))
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value $Value -Force -ErrorAction Stop | Out-Null
    if ("$(Get-RegValue $Path $Name)" -ne "$Value") {
        if ($null -eq $prev) { Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue }
        else { New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value $prev -Force | Out-Null }
        throw 'value did not take effect; rolled back'
    }
}

function Invoke-Remediation {
    param([string]$Id)
    switch ($Id) {
        'smb1' {
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop
            if ((Get-SmbServerConfiguration).EnableSMB1Protocol) { throw 'SMBv1 still enabled after the change' }
        }
        'wdigest' { Invoke-RegistryFix 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 }
        'rdp-nla' { Invoke-RegistryFix 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 1 }
        'guest-account' {
            $g = Get-LocalAccountBySidSuffix (Get-CimSafe Win32_UserAccount 'LocalAccount=True') '501'
            if ($null -eq $g) { throw 'Guest account not found' }
            $u = [ADSI]"WinNT://./$($g.Name),user"
            $u.UserFlags.Value = $u.UserFlags.Value -bor 0x2
            $u.SetInfo()
            $chk = Get-LocalAccountBySidSuffix (Get-CimSafe Win32_UserAccount 'LocalAccount=True') '501'
            if (-not $chk.Disabled) { throw 'Guest account still enabled after the change' }
        }
    }
}

function Start-Remediation {
    param([bool]$Apply, [string[]]$Only, [bool]$Elevated)
    if ($Apply) { Write-Err 'remediation: APPLY mode - allowlisted fixes will modify this host' }
    else { Write-Err 'remediation: DRY-RUN (no changes). Use -RemediateApply to apply.' }
    $any = $false
    foreach ($r in $script:Results) {
        if ($r.status -ne 'FAIL' -or $script:REMEDIABLE_IDS -notcontains $r.id) { continue }
        if (@($Only).Count -gt 0 -and $Only -notcontains $r.id) { continue }
        $any = $true
        $plan = Get-RemediationPlan $r.id
        $block = Get-RemediationBlocker $r.id $Elevated
        if (-not $Apply) {
            $note = ''
            if ($block) { $note = " (would be skipped: $block)" }
            Write-Err "  [plan] $($r.id): $plan$note"
            continue
        }
        if ($block) { Write-Err "  [skip] $($r.id): $block"; continue }
        try {
            Invoke-Remediation $r.id
            Write-Err "  [done] $($r.id): $plan"
        } catch {
            Write-Err "  [fail] $($r.id): $($_.Exception.Message)"
        }
    }
    if (-not $any) { Write-Err '  nothing to remediate (no FAILed checks in the allowlist)' }
    if ($Apply) { Write-Err 'remediation: finished. Re-run the audit to confirm.' }
}

# ===========================================================================
# CLI
# ===========================================================================

function Get-UsageText {
    @'
winserver-audit - security and health audit for a single Windows Server

Usage: winserver-audit.ps1 [options]       (run from an elevated prompt)

Every option also has the GNU-style spelling used by the Linux and macOS
auditors: -Json is --json, -NoReport is --no-report, -Output FILE is
--output FILE (or -o FILE, --output=FILE), -Ignore a,b is --ignore a,b, -Help
is -h/--help. Use one style per command line.

Runs read-only checks (RDP, firewall, updates, Defender, SMB, credential
protection, audit policy, ports, ...) and prints PASS/WARN/FAIL/N/A results.
Makes no network calls and changes nothing unless you ask (-PublicIp,
-Webhook, -RemediateApply).

Output (pick one; default is coloured text):
  -Json               Single JSON document (schema: shared/schema/host-audit.schema.json)
  -Jsonl              One JSON object per result line (SIEM / log pipelines)
  -Sarif              SARIF 2.1.0 (GitHub code scanning)
  -Markdown, -Md      Markdown report
  -Html               Self-contained HTML report (no external assets)

Report file:
  -Output FILE        Write the text report to FILE (default:
                      .\winserver-audit-report-<timestamp>.txt, readable only by
                      SYSTEM, Administrators and you). Refuses existing paths,
                      links and directories where non-admins can create files.
  -NoReport           Do not write a report file (stdout only)

CI/CD gating:
  -Strict             Exit 1 on WARN as well as FAIL
  -Ignore ID[,ID]     Keep these checks in the output but out of the exit code
  -FailOn ID[,ID]     Exit 1 if these checks are WARN or FAIL, even without -Strict
  -Baseline FILE      Compare with a previous -Json/-Jsonl run and report drift
  -FailOnDrift        Exit 1 if any check got worse than the baseline
  -Policy FILE        Threshold overrides (KEY=INTEGER); see config\roles\
  -ListChecks         Print every check id with its severity, then exit

Opt-in side effects:
  -PublicIp           Look up the public IP via api.ipify.org (one HTTPS call)
  -Webhook URL        POST a minimal summary (WARN/FAIL only) to an https:// URL.
                      Prefer WINSERVER_AUDIT_WEBHOOK_URL in the environment so a
                      token stays out of the command line and history.
  -WebhookOn WHEN     'always' (default) or 'fail' (only when there are FAILs)
  -Remediate          Print the fix plan for FAILed checks (DRY-RUN, no changes)
  -RemediateApply     Apply the allowlisted fixes (elevated; modifies the host)
  -RemediateOnly ID[,ID]  Limit remediation to these check ids

  -Version            Print the version and exit
  -Help               Show this help and exit

Environment:
  WINSERVER_AUDIT_WEBHOOK_URL  Webhook URL (used when -Webhook is not given)
  NO_COLOR                     Disable coloured output

Exit codes:
  0  no FAIL findings (WARN allowed unless -Strict)
  1  FAIL findings (or WARN with -Strict / -FailOn, or drift with -FailOnDrift)
  2  usage or configuration error (nothing was audited)

Examples:
  .\winserver-audit.ps1
  .\winserver-audit.ps1 -Json -Strict -NoReport > audit.json
  .\winserver-audit.ps1 -Json -Baseline baseline.json -FailOnDrift
  .\winserver-audit.ps1 -Policy C:\ProgramData\winserver-audit\policy.conf -Ignore rdp-port
'@
}

function Get-CheckListText {
    $lines = @(('{0,-24} {1,-9} {2}' -f 'ID', 'SEVERITY', 'REMEDIATION'))
    foreach ($id in $script:CheckMeta.Keys) {
        $m = $script:CheckMeta[$id]
        $lines += ('{0,-24} {1,-9} {2}' -f $id, $m.sev, $m.rem)
    }
    $lines -join "`n"
}

function Stop-Usage {
    param([string]$Message)
    Write-Err "error: $Message"
    exit 2
}

# GNU-style long options shared with the Linux and macOS auditors. Under
# "powershell -File" PowerShell binds --json and the hyphenated aliases by
# name, and leaves --opt=value in $args. Invoked from a PowerShell prompt,
# "--json" is not a parameter token, so every --option and its value binds
# POSITIONALLY to the string parameters below, in this order, and the rest
# reaches $args. When the first positionally bindable value is a --option,
# the original token order is rebuilt from them; mixing -Output-style and
# --output-style string options then fails as an unknown argument (exit 2).
$script:POSITIONAL_PARAMS = @('Output', 'Ignore', 'FailOn', 'Baseline', 'Policy', 'Webhook', 'WebhookOn', 'RemediateOnly')
$script:LONG_SWITCHES = [ordered]@{
    'json' = 'Json'; 'jsonl' = 'Jsonl'; 'sarif' = 'Sarif'; 'markdown' = 'Markdown'; 'md' = 'Md'; 'html' = 'Html'
    'no-report' = 'NoReport'; 'strict' = 'Strict'; 'fail-on-drift' = 'FailOnDrift'; 'list-checks' = 'ListChecks'
    'public-ip' = 'PublicIp'; 'no-public-ip' = 'NoPublicIp'; 'remediate' = 'Remediate'; 'remediate-apply' = 'RemediateApply'
    'version' = 'Version'; 'help' = 'Help'
}
$script:LONG_VALUES = [ordered]@{
    'output' = 'Output'; 'ignore' = 'Ignore'; 'fail-on' = 'FailOn'; 'baseline' = 'Baseline'; 'policy' = 'Policy'
    'webhook' = 'Webhook'; 'webhook-on' = 'WebhookOn'; 'remediate-only' = 'RemediateOnly'
}

# Resolve-LongOption OPTIONS ARGS -> @{ Options; Rest; Error }. Pure: OPTIONS is
# a copy of the bound parameters, ARGS the unbound arguments ($args).
function Resolve-LongOption {
    param([hashtable]$Options, [object[]]$ExtraArgs)
    $o = @{} + $Options
    $tok = { param($v) if ($v -is [array]) { (@($v) | ForEach-Object { "$_" }) -join ',' } else { "$v" } }
    $tokens = @()
    $firstBound = $null
    foreach ($p in $script:POSITIONAL_PARAMS) {
        if ($null -ne $o[$p] -and "$(& $tok $o[$p])" -ne '') { $firstBound = $p; break }
    }
    if ($firstBound -and (& $tok $o[$firstBound]).StartsWith('--')) {
        foreach ($p in $script:POSITIONAL_PARAMS) {
            if ($null -ne $o[$p] -and "$(& $tok $o[$p])" -ne '') { $tokens += (& $tok $o[$p]); $o[$p] = $null }
        }
    }
    foreach ($a in @($ExtraArgs)) { if ($null -ne $a) { $tokens += (& $tok $a) } }

    $rest = @()
    $i = 0
    while ($i -lt $tokens.Count) {
        $t = $tokens[$i]; $i++
        if (-not $t.StartsWith('--') -or $t -eq '--') { $rest += $t; continue }
        $name = $t.Substring(2); $val = $null
        $eq = $name.IndexOf('=')
        if ($eq -ge 0) { $val = $name.Substring($eq + 1); $name = $name.Substring(0, $eq) }
        $name = $name.ToLowerInvariant()
        if ($script:LONG_SWITCHES.Contains($name)) {
            if ($null -ne $val) { return @{ Options = $o; Rest = $rest; Error = "--$name takes no value" } }
            $o[$script:LONG_SWITCHES[$name]] = $true
        } elseif ($script:LONG_VALUES.Contains($name)) {
            if ($null -eq $val) {
                if ($i -ge $tokens.Count -or $tokens[$i].StartsWith('--')) { return @{ Options = $o; Rest = $rest; Error = "--$name requires a value" } }
                $val = $tokens[$i]; $i++
            }
            $key = $script:LONG_VALUES[$name]
            if ($null -ne $o[$key] -and "$(& $tok $o[$key])" -ne '') { return @{ Options = $o; Rest = $rest; Error = "--$name given more than once" } }
            $o[$key] = $val
        } else {
            $rest += $t
        }
    }
    @{ Options = $o; Rest = $rest; Error = $null }
}

function Invoke-WinServerAudit {
    param([hashtable]$O, [object[]]$ExtraArgs)

    if ($O.Help) { Write-Stdout (Get-UsageText); return 0 }
    if ($O.Version) { Write-Stdout "$($script:WA_NAME) $($script:WA_VERSION) ($($script:WA_COMMIT))"; return 0 }
    if ($O.ListChecks) { Write-Stdout (Get-CheckListText); return 0 }

    # ---- validate everything before auditing (exit 2 on any problem) -----
    if (@($ExtraArgs).Count -gt 0) { Stop-Usage ("unknown argument: {0} (see -Help)" -f (ConvertTo-SafeText "$($ExtraArgs[0])")) }
    $modes = @(@([bool]$O.Json, [bool]$O.Jsonl, [bool]$O.Sarif, ([bool]$O.Markdown -or [bool]$O.Md), [bool]$O.Html) | Where-Object { $_ }).Count
    if ($modes -gt 1) { Stop-Usage 'choose only one of -Json, -Jsonl, -Sarif, -Markdown, -Html' }
    if ($O.Output -and $O.NoReport) { Stop-Usage '-Output and -NoReport are mutually exclusive' }
    if ($O.PublicIp -and $O.NoPublicIp) { Stop-Usage '-PublicIp and -NoPublicIp are mutually exclusive' }
    if ($O.FailOnDrift -and -not $O.Baseline) { Stop-Usage '-FailOnDrift requires -Baseline' }
    if ($O.RemediateApply -and $O.Remediate) { Stop-Usage 'use either -Remediate (dry run) or -RemediateApply' }

    $ids = @($script:CheckMeta.Keys)
    $script:IgnoreIds = Split-IdList $O.Ignore
    $script:FailOnIds = Split-IdList $O.FailOn
    $remOnly = Split-IdList $O.RemediateOnly
    $bad = Find-UnknownId $script:IgnoreIds $ids; if ($bad) { Stop-Usage ("unknown check id in -Ignore: {0} (see -ListChecks)" -f (ConvertTo-SafeText $bad)) }
    $bad = Find-UnknownId $script:FailOnIds $ids; if ($bad) { Stop-Usage ("unknown check id in -FailOn: {0} (see -ListChecks)" -f (ConvertTo-SafeText $bad)) }
    $bad = Find-UnknownId $remOnly $script:REMEDIABLE_IDS; if ($bad) { Stop-Usage ("-RemediateOnly accepts only: {0} (got {1})" -f ($script:REMEDIABLE_IDS -join ', '), (ConvertTo-SafeText $bad)) }
    if ($remOnly.Count -gt 0 -and -not ($O.Remediate -or $O.RemediateApply)) { Stop-Usage '-RemediateOnly requires -Remediate or -RemediateApply' }

    $whUrl = $O.Webhook
    if (-not $whUrl -and $env:WINSERVER_AUDIT_WEBHOOK_URL) { $whUrl = $env:WINSERVER_AUDIT_WEBHOOK_URL }
    if ($whUrl -and -not (Test-WebhookUrl $whUrl)) { Stop-Usage 'webhook URL must be https:// with no spaces, quotes or control characters' }
    $whOn = 'always'
    if ($O.WebhookOn) {
        if ($O.WebhookOn -notin @('always', 'fail')) { Stop-Usage "-WebhookOn must be 'always' or 'fail'" }
        $whOn = $O.WebhookOn
    }

    if (-not (Test-IsWindowsHost)) { Stop-Usage 'winserver-audit runs on Windows only (use vps-audit on Linux)' }

    $elevated = Test-IsElevated
    if ($O.RemediateApply -and -not $elevated) { Stop-Usage '-RemediateApply needs an elevated (Administrator) prompt' }

    $script:Pol = [ordered]@{}
    foreach ($k in $script:PolicyDefaults.Keys) { $script:Pol[$k] = $script:PolicyDefaults[$k] }
    if ($O.Policy) {
        try {
            $pf = Assert-TrustedFile $O.Policy 'policy file'
            $over = Read-PolicyLine @(Get-Content -LiteralPath $pf) @($script:PolicyDefaults.Keys)
        } catch { Stop-Usage "$($_.Exception.Message): $(ConvertTo-SafeText $O.Policy)" }
        foreach ($k in $over.Keys) { $script:Pol[$k] = $over[$k] }
        $oe = Find-PolicyOrderError $script:Pol
        if ($oe) { Stop-Usage $oe }
    }

    $baseMap = $null
    if ($O.Baseline) {
        try {
            $bf = Assert-TrustedFile $O.Baseline 'baseline file'
            $baseMap = ConvertFrom-BaselineText (Get-Content -LiteralPath $bf -Raw)
        } catch { Stop-Usage "baseline: $($_.Exception.Message)" }
        if ($baseMap.Count -eq 0) { Stop-Usage 'baseline file contains no check results' }
    }

    $script:MachineOutput = ($modes -gt 0)
    $script:UseColor = -not $env:NO_COLOR -and -not $script:MachineOutput
    $ts = Get-Date -Format 'yyyyMMdd_HHmmss'
    $hostName = [Environment]::MachineName

    if (-not $O.NoReport) {
        $rp = $O.Output
        if (-not $rp) { $rp = Join-Path (Get-Location).ProviderPath "winserver-audit-report-$ts.txt" }
        try { $script:ReportWriter = Open-ReportFile $rp } catch { Stop-Usage $_.Exception.Message }
        $script:ReportPath = [IO.Path]::GetFullPath($rp)
    }

    try {
        # ---- header ---------------------------------------------------------
        Write-Console "Windows Server Security Audit - $($script:WA_NAME) $($script:WA_VERSION)" 'Cyan'
        Write-ReportLine "Windows Server Security Audit - $($script:WA_NAME) $($script:WA_VERSION)"
        if (-not $elevated) {
            Write-Err 'warning: not running elevated - lockout, password, audit-policy, Security log and OpenSSH checks are partial or unverified'
        }
        Write-Section 'System Information'
        $os = Get-CimSafe Win32_OperatingSystem
        $cs = Get-CimSafe Win32_ComputerSystem
        Write-Info 'Hostname' $hostName
        if ($os) {
            Write-Info 'Operating System' ("{0} (build {1})" -f $os[0].Caption, $os[0].BuildNumber)
            try { Write-Info 'Uptime' ("{0:%d}d {0:hh}h {0:mm}m" -f ((Get-Date) - $os[0].LastBootUpTime)) } catch { Write-Verbose 'uptime unavailable' }
        }
        if ($cs) {
            $roles = @('Standalone workstation', 'Member workstation', 'Standalone server', 'Member server', 'Backup domain controller', 'Primary domain controller')
            $role = "$($cs[0].DomainRole)"
            if ($role -match '^[0-5]$') { $role = $roles[[int]$role] }
            Write-Info 'Role' ("{0} ({1})" -f $role, $cs[0].Domain)
            if ("$($cs[0].DomainRole)" -match '^[45]$') { Write-Err 'note: this is a domain controller - local account checks reflect domain accounts' }
        }
        Write-Info 'PowerShell' ("{0} {1}" -f $PSVersionTable.PSEdition, $PSVersionTable.PSVersion)
        Write-Info 'Elevated' "$elevated"
        if ($O.PublicIp) { Write-Info 'Public IP' (Get-PublicIpAddress) }
        Write-Info 'Report time' $ts

        # ---- checks ---------------------------------------------------------
        $P = $script:Pol
        Write-Section 'Security Audit Results'
        Invoke-CheckPendingReboot
        Invoke-CheckRdp
        Invoke-CheckOpenSsh $elevated
        Invoke-CheckFirewall
        Invoke-CheckPatching $P.PATCH_AGE_WARN $P.PATCH_AGE_FAIL
        Invoke-CheckAccountPolicy $elevated
        Invoke-CheckSecurityLog $P.FAILED_LOGINS_WARN $P.FAILED_LOGINS_FAIL
        Invoke-CheckService $P.SERVICES_WARN $P.SERVICES_FAIL
        Invoke-CheckPort $P.PUBLIC_PORTS_WARN $P.PUBLIC_PORTS_FAIL
        Invoke-CheckResource $P
        Invoke-CheckAuditPolicy $elevated
        Invoke-CheckSmb
        Invoke-CheckAccount $P.ADMINS_WARN $P.ADMINS_FAIL
        Invoke-CheckDefender $P.AV_SIG_AGE_WARN $P.AV_SIG_AGE_FAIL
        Invoke-CheckCredentialProtection
        Invoke-CheckWinRm
        Invoke-CheckProtocol

        # Run order differs from the metadata order; present in metadata order.
        $order = @{}; $i = 0
        foreach ($k in $script:CheckMeta.Keys) { $order[$k] = $i++ }
        $sorted = @($script:Results | Sort-Object { $order[$_.id] })
        $script:Results.Clear(); foreach ($r in $sorted) { $script:Results.Add($r) }

        if ($null -ne $baseMap) {
            $cur = [ordered]@{}
            foreach ($r in $script:Results) { $cur[$r.id] = $r.status }
            $script:Drift = Compare-Baseline $cur $baseMap
        }
        $ec = Get-ExitCode ([bool]$O.Strict) ([bool]$O.FailOnDrift)
        $s = Get-Summary

        Write-Section 'Summary'
        Write-Console ("PASS {0}  WARN {1}  FAIL {2}  N/A {3}" -f $s.pass, $s.warn, $s.fail, $s.not_applicable)
        Write-ReportLine ("PASS {0}  WARN {1}  FAIL {2}  N/A {3}" -f $s.pass, $s.warn, $s.fail, $s.not_applicable)
        if ($null -ne $script:Drift) {
            $d = $script:Drift
            $line = "Drift vs baseline: regressed $(@($d.Regressed).Count), improved $(@($d.Improved).Count), new $(@($d.New).Count), removed $(@($d.Removed).Count)"
            Write-Console $line; Write-ReportLine $line
            foreach ($e in @($d.Regressed)) { Write-Console "  regressed $($e.id): $($e.from) -> $($e.to)" 'Red'; Write-ReportLine "  regressed $($e.id): $($e.from) -> $($e.to)" }
        }
        if ($script:ReportWriter) { Write-Console "Report written to $($script:ReportPath)" 'DarkGray' }

        # ---- machine output -------------------------------------------------
        $prevEnc = $null
        if ($script:MachineOutput) {
            try { $prevEnc = [Console]::OutputEncoding; [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { $prevEnc = $null }
        }
        try {
            if ($O.Json) { Write-Stdout (Get-JsonDocument $ec $ts $hostName $O.Baseline) }
            elseif ($O.Jsonl) { Write-Stdout (Get-JsonlDocument $ts $hostName) }
            elseif ($O.Sarif) { Write-Stdout (Get-SarifDocument) }
            elseif ($O.Markdown -or $O.Md) { Write-Stdout (Get-MarkdownDocument $ts $hostName $O.Baseline) }
            elseif ($O.Html) { Write-Stdout (Get-HtmlDocument $ts $hostName) }
        } finally {
            if ($null -ne $prevEnc) { try { [Console]::OutputEncoding = $prevEnc } catch { Write-Verbose 'encoding restore failed' } }
        }

        if ($whUrl -and ($whOn -eq 'always' -or $s.fail -gt 0)) { Send-Webhook $whUrl (Get-WebhookPayload $hostName $ts) }
        if ($O.Remediate -or $O.RemediateApply) { Start-Remediation ([bool]$O.RemediateApply) $remOnly $elevated }
        return $ec
    } finally {
        if ($script:ReportWriter) { $script:ReportWriter.Dispose(); $script:ReportWriter = $null }
    }
}

# Guarded entry point: dot-sourcing (". .\winserver-audit.ps1", as the Pester
# suite does) loads the functions without running an audit.
if ($MyInvocation.InvocationName -ne '.') {
    # Only the last value is the exit code; anything else that reached the
    # pipeline is dropped rather than misread as a status.
    $options = @{
        Json = [bool]$Json; Jsonl = [bool]$Jsonl; Sarif = [bool]$Sarif; Markdown = [bool]$Markdown; Md = [bool]$Md; Html = [bool]$Html
        Output = $Output; NoReport = [bool]$NoReport; Strict = [bool]$Strict; Ignore = $Ignore; FailOn = $FailOn
        Baseline = $Baseline; FailOnDrift = [bool]$FailOnDrift; Policy = $Policy; ListChecks = [bool]$ListChecks
        PublicIp = [bool]$PublicIp; NoPublicIp = [bool]$NoPublicIp; Webhook = $Webhook; WebhookOn = $WebhookOn
        Remediate = [bool]$Remediate; RemediateApply = [bool]$RemediateApply; RemediateOnly = $RemediateOnly
        Version = [bool]$Version; Help = [bool]$Help
    }
    $resolved = Resolve-LongOption $options @($args)
    if ($resolved.Error) { Stop-Usage ("{0} (see -Help)" -f $resolved.Error) }
    $out = @(Invoke-WinServerAudit -O $resolved.Options -ExtraArgs $resolved.Rest)
    $code = 2
    if ($out.Count -gt 0 -and "$($out[-1])" -match '^[0-2]$') { $code = [int]"$($out[-1])" }
    exit $code
}
