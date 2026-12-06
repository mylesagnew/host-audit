# Pester 5 suite. Dot-sources the script (the guarded entry point does not run
# an audit) and tests the pure evaluators, parsers and serialisers, so it runs
# on any OS with PowerShell 5.1+ or 7+. Host checks are exercised by CI on real
# Windows Server runners.

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot '..\scripts\winserver-audit.ps1'
    $script:RepoRoot = Join-Path $PSScriptRoot '..'
    . $script:ScriptPath
    $script:MachineOutput = $true

    function Reset-ResultList {
        $script:Results.Clear()
        $script:IgnoreIds = @()
        $script:FailOnIds = @()
        $script:Drift = $null
    }
}

Describe 'Get-ThresholdStatus' {
    It 'bands <Value> against 50/80 as <Expected>' -TestCases @(
        @{ Value = 0; Expected = 'PASS' }
        @{ Value = 49; Expected = 'PASS' }
        @{ Value = 50; Expected = 'WARN' }
        @{ Value = 79; Expected = 'WARN' }
        @{ Value = 80; Expected = 'FAIL' }
        @{ Value = 100; Expected = 'FAIL' }
    ) {
        param($Value, $Expected)
        Get-ThresholdStatus $Value 50 80 | Should -Be $Expected
    }
    It 'returns NA (never a false FAIL) when the value is <Value>' -TestCases @(
        @{ Value = $null }, @{ Value = '' }, @{ Value = 'abc' }, @{ Value = '-1' }, @{ Value = '1.5' }
    ) {
        param($Value)
        Get-ThresholdStatus $Value 50 80 | Should -Be 'NA'
    }
}

Describe 'RDP evaluators' {
    It 'NA when RDP is disabled' {
        (Get-VerdictRdpNla $false 0).Status | Should -Be 'NA'
        (Get-VerdictRdpSecurityLayer $false 0).Status | Should -Be 'NA'
        (Get-VerdictRdpPort $false 3389).Status | Should -Be 'NA'
    }
    It 'NLA required passes, otherwise fails' {
        (Get-VerdictRdpNla $true 1).Status | Should -Be 'PASS'
        (Get-VerdictRdpNla $true 0).Status | Should -Be 'FAIL'
        (Get-VerdictRdpNla $true $null).Status | Should -Be 'FAIL'
    }
    It 'security layer <Layer> is <Expected>' -TestCases @(
        @{ Layer = 2; Expected = 'PASS' }, @{ Layer = 1; Expected = 'WARN' }, @{ Layer = 0; Expected = 'FAIL' }, @{ Layer = $null; Expected = 'WARN' }
    ) {
        param($Layer, $Expected)
        (Get-VerdictRdpSecurityLayer $true $Layer).Status | Should -Be $Expected
    }
    It 'default port warns, custom port passes' {
        (Get-VerdictRdpPort $true 3389).Status | Should -Be 'WARN'
        (Get-VerdictRdpPort $true 53389).Status | Should -Be 'PASS'
    }
}

Describe 'OpenSSH' {
    It 'password auth no passes, anything else fails' {
        (Get-VerdictSshPassword 'no').Status | Should -Be 'PASS'
        (Get-VerdictSshPassword 'yes').Status | Should -Be 'FAIL'
        (Get-VerdictSshPassword '').Status | Should -Be 'FAIL'
    }
    It 'an unverified PASS is downgraded to WARN and tagged' {
        $v = Get-VerdictUnverified (Get-VerdictSshPassword 'no')
        $v.Status | Should -Be 'WARN'
        $v.Message | Should -Match 'unverified'
        (Get-VerdictUnverified (Get-VerdictSshPassword 'yes')).Status | Should -Be 'FAIL'
    }
    It 'reads sshd -T output' {
        Get-SshdOption @('port 22', 'passwordauthentication no') 'PasswordAuthentication' 'yes' | Should -Be 'no'
        Get-SshdOption @('port 22') 'PasswordAuthentication' 'yes' | Should -Be 'yes'
    }
    It 'config fallback is first-match, comment-aware and stops at Match' {
        $cfg = @('# PasswordAuthentication no', 'PasswordAuthentication yes', 'PasswordAuthentication no')
        Get-SshdConfigFallback $cfg 'PasswordAuthentication' 'yes' | Should -Be 'yes'
        $cfg2 = @('Match Group administrators', '  PasswordAuthentication no')
        Get-SshdConfigFallback $cfg2 'PasswordAuthentication' 'yes' | Should -Be 'yes'
    }
}

Describe 'Get-VerdictFirewall' {
    BeforeAll {
        function P($n, $e, $i) { [pscustomobject]@{ Name = $n; Enabled = $e; Inbound = $i } }
    }
    It 'passes when all profiles are on with Block or NotConfigured inbound' {
        (Get-VerdictFirewall @((P Domain $true Block), (P Private $true NotConfigured), (P Public $true Block))).Status | Should -Be 'PASS'
    }
    It 'fails when any profile is off' {
        $v = Get-VerdictFirewall @((P Domain $false Block), (P Private $true Block), (P Public $true Block))
        $v.Status | Should -Be 'FAIL'
        $v.Message | Should -Match 'Domain'
    }
    It 'fails when inbound default is Allow' {
        (Get-VerdictFirewall @((P Domain $true Block), (P Public $true Allow))).Status | Should -Be 'FAIL'
    }
    It 'NA with no profiles' {
        (Get-VerdictFirewall @()).Status | Should -Be 'NA'
    }
}

Describe 'Patching evaluators' {
    It 'auto-updates <Case>' -TestCases @(
        @{ Case = 'service disabled'; No = $null; Opt = 4; Dis = $true; Expected = 'FAIL' }
        @{ Case = 'NoAutoUpdate=1'; No = 1; Opt = 4; Dis = $false; Expected = 'FAIL' }
        @{ Case = 'AUOptions=4'; No = $null; Opt = 4; Dis = $false; Expected = 'PASS' }
        @{ Case = 'AUOptions=3'; No = $null; Opt = 3; Dis = $false; Expected = 'WARN' }
        @{ Case = 'not configured'; No = $null; Opt = $null; Dis = $false; Expected = 'WARN' }
    ) {
        param($Case, $No, $Opt, $Dis, $Expected)
        (Get-VerdictAutoUpdate $No $Opt $Dis $false).Status | Should -Be $Expected -Because $Case
    }
    It 'pending security updates fail' {
        (Get-VerdictPendingUpdate 2 5 1).Status | Should -Be 'FAIL'
    }
    It 'non-security updates warn' {
        (Get-VerdictPendingUpdate 0 3 1).Status | Should -Be 'WARN'
    }
    It 'clean and fresh passes' {
        (Get-VerdictPendingUpdate 0 0 1).Status | Should -Be 'PASS'
    }
    It 'clean but stale cache is WARN, not a false PASS' {
        $v = Get-VerdictPendingUpdate 0 0 30
        $v.Status | Should -Be 'WARN'
        $v.Message | Should -Match '30 days'
    }
    It 'clean with no recorded scan is WARN' {
        (Get-VerdictPendingUpdate 0 0 $null).Status | Should -Be 'WARN'
    }
    It 'stale cache keeps a FAIL a FAIL' {
        (Get-VerdictPendingUpdate 1 1 30).Status | Should -Be 'FAIL'
    }
    It 'agent unavailable is NA' {
        (Get-VerdictPendingUpdate $null $null $null).Status | Should -Be 'NA'
    }
}

Describe 'Account policy' {
    It 'lockout <T> is <Expected>' -TestCases @(
        @{ T = 0; Expected = 'FAIL' }, @{ T = 5; Expected = 'PASS' }, @{ T = 10; Expected = 'PASS' }, @{ T = 50; Expected = 'WARN' }, @{ T = $null; Expected = 'NA' }
    ) {
        param($T, $Expected)
        (Get-VerdictLockout $T).Status | Should -Be $Expected
    }
    It 'password length <L> complexity <C> is <Expected>' -TestCases @(
        @{ L = 7; C = 1; Expected = 'FAIL' }, @{ L = 12; C = 0; Expected = 'WARN' }, @{ L = 14; C = 1; Expected = 'PASS' }, @{ L = $null; C = 1; Expected = 'NA' }
    ) {
        param($L, $C, $Expected)
        (Get-VerdictPasswordPolicy $L $C).Status | Should -Be $Expected
    }
    It 'parses only the [System Access] section of a secedit export' {
        $inf = @('[Unicode]', 'Unicode=yes', '[System Access]', 'MinimumPasswordLength = 14', 'LockoutBadCount = 0', 'PasswordComplexity = 1', '[Event Audit]', 'MinimumPasswordLength = 99')
        $h = ConvertFrom-SecEditInf $inf
        $h['MinimumPasswordLength'] | Should -Be '14'
        $h['LockoutBadCount'] | Should -Be '0'
        $h['PasswordComplexity'] | Should -Be '1'
    }
}

Describe 'Audit policy' {
    BeforeAll {
        $script:Csv = @(
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value'
            'SRV01,System,Credential Validation,{0CCE923F-69AE-11D9-BED3-505054503030},Success,,1'
            'SRV01,System,Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3'
            'SRV01,System,Special Logon,{0CCE921B-69AE-11D9-BED3-505054503030},Success,,1'
            'SRV01,System,User Account Management,{0CCE9235-69AE-11D9-BED3-505054503030},Success and Failure,,3'
            'SRV01,System,Security Group Management,{0CCE9237-69AE-11D9-BED3-505054503030},Success,,1'
            'SRV01,System,Audit Policy Change,{0CCE922F-69AE-11D9-BED3-505054503030},Success,,1'
            ''
        )
    }
    It 'parses settings by GUID, case-insensitively and by position' {
        $h = ConvertFrom-AuditPolCsv $script:Csv
        $h['{0CCE9215-69AE-11D9-BED3-505054503030}'] | Should -Be 3
        $h.Count | Should -Be 6
    }
    It 'ignores a localised header' {
        $loc = @('Computername,Richtlinienziel,Unterkategorie,GUID,Einschluss,Ausschluss,Wert') + $script:Csv[1..6]
        (ConvertFrom-AuditPolCsv $loc).Count | Should -Be 6
    }
    It 'Server defaults (Credential Validation success only) are WARN' {
        $v = Get-VerdictAuditPolicy (ConvertFrom-AuditPolCsv $script:Csv) $script:RequiredAudit
        $v.Status | Should -Be 'WARN'
        $v.Message | Should -Match 'Credential Validation'
    }
    It 'a required category with no auditing is FAIL' {
        $h = ConvertFrom-AuditPolCsv $script:Csv
        $h['{0CCE9215-69AE-11D9-BED3-505054503030}'] = 0
        (Get-VerdictAuditPolicy $h $script:RequiredAudit).Status | Should -Be 'FAIL'
    }
    It 'everything required is PASS' {
        $h = @{}
        foreach ($k in $script:RequiredAudit.Keys) { $h[$k] = 3 }
        (Get-VerdictAuditPolicy $h $script:RequiredAudit).Status | Should -Be 'PASS'
    }
    It 'unreadable is NA' {
        (Get-VerdictAuditPolicy @{} $script:RequiredAudit).Status | Should -Be 'NA'
    }
}

Describe 'Ports' {
    It 'classifies loopback addresses' -TestCases @(
        @{ A = '127.0.0.1'; L = $true }, @{ A = '127.0.0.53'; L = $true }, @{ A = '::1'; L = $true }, @{ A = '[::1]'; L = $true }
        @{ A = '::ffff:127.0.0.1'; L = $true }, @{ A = '0.0.0.0'; L = $false }, @{ A = '::'; L = $false }, @{ A = '10.0.0.4'; L = $false }
        @{ A = 'fe80::1%4'; L = $false }
    ) {
        param($A, $L)
        Test-LoopbackAddress $A | Should -Be $L
    }
    It 'counts unique public ports below the dynamic range' {
        $e = @(
            [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 3389 }
            [pscustomobject]@{ LocalAddress = '::'; LocalPort = 3389 }
            [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 445 }
            [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = 8080 }
            [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 49664 }
            [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 49665 }
        )
        $s = Get-PublicPortSummary $e
        $s.Ports | Should -Be @(445, 3389)
        $s.Dynamic | Should -Be 2
    }
}

Describe 'Service evaluators' {
    It 'detects unquoted service path <P> as <Expected>' -TestCases @(
        @{ P = 'C:\Program Files\Vendor\agent.exe'; Expected = $true }
        @{ P = 'C:\Program Files\Vendor\agent.exe -run'; Expected = $true }
        @{ P = '"C:\Program Files\Vendor\agent.exe" -run'; Expected = $false }
        @{ P = 'C:\Windows\system32\svchost.exe -k netsvcs -p'; Expected = $false }
        @{ P = 'C:\Tools\agent.exe --config "C:\Program Files\x"'; Expected = $false }
        @{ P = ''; Expected = $false }
        @{ P = $null; Expected = $false }
    ) {
        param($P, $Expected)
        Test-UnquotedServicePath $P | Should -Be $Expected
    }
    It 'unquoted list fails, empty passes' {
        (Get-VerdictUnquoted @('VendorAgent')).Status | Should -Be 'FAIL'
        (Get-VerdictUnquoted @()).Status | Should -Be 'PASS'
    }
    It 'running spooler warns, disabled or missing passes' {
        (Get-VerdictSpooler 'Running' 'Auto').Status | Should -Be 'WARN'
        (Get-VerdictSpooler 'Stopped' 'Disabled').Status | Should -Be 'PASS'
        (Get-VerdictSpooler $null $null).Status | Should -Be 'PASS'
    }
}

Describe 'Hardening evaluators' {
    It 'SMBv1' {
        (Get-VerdictSmb1 $true).Status | Should -Be 'FAIL'
        (Get-VerdictSmb1 $false).Status | Should -Be 'PASS'
        (Get-VerdictSmb1 $null).Status | Should -Be 'NA'
    }
    It 'SMB signing' {
        (Get-VerdictSmbSigning $true).Status | Should -Be 'PASS'
        (Get-VerdictSmbSigning $false).Status | Should -Be 'WARN'
    }
    It 'Guest and built-in Administrator' {
        (Get-VerdictGuest $false).Status | Should -Be 'FAIL'
        (Get-VerdictGuest $true).Status | Should -Be 'PASS'
        (Get-VerdictGuest $null).Status | Should -Be 'NA'
        (Get-VerdictBuiltinAdmin $false 'Administrator').Status | Should -Be 'WARN'
        (Get-VerdictBuiltinAdmin $false 'srvadmin').Status | Should -Be 'PASS'
        (Get-VerdictBuiltinAdmin $true 'Administrator').Status | Should -Be 'PASS'
    }
    It 'Defender <Case>' -TestCases @(
        @{ Case = 'absent'; Pr = $false; Av = $null; Rt = $null; Age = $null; Mode = ''; Expected = 'WARN' }
        @{ Case = 'passive'; Pr = $true; Av = $true; Rt = $true; Age = 0; Mode = 'Passive Mode'; Expected = 'WARN' }
        @{ Case = 'av off'; Pr = $true; Av = $false; Rt = $false; Age = 0; Mode = 'Normal'; Expected = 'FAIL' }
        @{ Case = 'rtp off'; Pr = $true; Av = $true; Rt = $false; Age = 0; Mode = 'Normal'; Expected = 'FAIL' }
        @{ Case = 'fresh'; Pr = $true; Av = $true; Rt = $true; Age = 1; Mode = 'Normal'; Expected = 'PASS' }
        @{ Case = 'stale'; Pr = $true; Av = $true; Rt = $true; Age = 5; Mode = 'Normal'; Expected = 'WARN' }
        @{ Case = 'very stale'; Pr = $true; Av = $true; Rt = $true; Age = 30; Mode = 'Normal'; Expected = 'FAIL' }
    ) {
        param($Case, $Pr, $Av, $Rt, $Age, $Mode, $Expected)
        (Get-VerdictDefender $Pr $Av $Rt $Age $Mode 3 7).Status | Should -Be $Expected -Because $Case
    }
    It 'decodes Security Center productState <State> as enabled=<Enabled> current=<Current>' -TestCases @(
        @{ State = 266240; Enabled = $true; Current = $true }    # 0x041000 on, current
        @{ State = 266256; Enabled = $true; Current = $false }   # 0x041010 on, out of date
        @{ State = 266496; Enabled = $true; Current = $false }   # 0x041100 on, expired
        @{ State = 262144; Enabled = $false; Current = $true }   # 0x040000 off
        @{ State = 262400; Enabled = $false; Current = $true }   # 0x040100 snoozed
    ) {
        param($State, $Enabled, $Current)
        $r = @(ConvertFrom-WscAntivirus @([pscustomobject]@{ displayName = 'Contoso AV'; productState = $State }))
        @($r).Count | Should -Be 1
        $r[0].Name | Should -Be 'Contoso AV'
        $r[0].Enabled | Should -Be $Enabled
        $r[0].UpToDate | Should -Be $Current
    }
    It 'Security Center parsing skips Defender, unnamed and unparseable entries' {
        $r = ConvertFrom-WscAntivirus @(
            [pscustomobject]@{ displayName = 'Windows Defender'; productState = 397568 }
            [pscustomobject]@{ displayName = 'Microsoft Defender Antivirus'; productState = 397568 }
            [pscustomobject]@{ displayName = ''; productState = 266240 }
            [pscustomobject]@{ displayName = 'Broken AV'; productState = 'x' }
            [pscustomobject]@{ displayName = 'No State AV' }
            $null
        )
        @($r).Count | Should -Be 0
        @(ConvertFrom-WscAntivirus @()).Count | Should -Be 0
    }
    It 'Defender with third-party AV: <Case>' -TestCases @(
        @{ Case = 'defender off, 3p on+current'; Pr = $true; Av = $false; Rt = $false; Mode = 'Not running'; En = $true; Cur = $true; Expected = 'PASS' }
        @{ Case = 'defender passive, 3p on+current'; Pr = $true; Av = $true; Rt = $true; Mode = 'Passive Mode'; En = $true; Cur = $true; Expected = 'PASS' }
        @{ Case = 'defender absent, 3p on+current'; Pr = $false; Av = $null; Rt = $null; Mode = ''; En = $true; Cur = $true; Expected = 'PASS' }
        @{ Case = 'defender off, 3p on+outdated'; Pr = $true; Av = $false; Rt = $false; Mode = 'Not running'; En = $true; Cur = $false; Expected = 'WARN' }
        @{ Case = 'defender off, 3p off'; Pr = $true; Av = $false; Rt = $false; Mode = 'Not running'; En = $false; Cur = $true; Expected = 'FAIL' }
        @{ Case = 'defender absent, 3p off'; Pr = $false; Av = $null; Rt = $null; Mode = ''; En = $false; Cur = $true; Expected = 'WARN' }
    ) {
        param($Case, $Pr, $Av, $Rt, $Mode, $En, $Cur, $Expected)
        $tp = @([pscustomobject]@{ Name = 'Contoso AV'; Enabled = $En; UpToDate = $Cur })
        $v = Get-VerdictDefender $Pr $Av $Rt 0 $Mode 3 7 $tp
        $v.Status | Should -Be $Expected -Because $Case
        if ($Expected -eq 'PASS') { $v.Message | Should -Match 'Contoso AV' }
    }
    It 'a healthy Defender keeps its own verdict when a third-party AV is also listed' {
        $tp = @([pscustomobject]@{ Name = 'Contoso AV'; Enabled = $true; UpToDate = $true })
        (Get-VerdictDefender $true $true $true 1 'Normal' 3 7 $tp).Message | Should -Match '^Defender real-time protection on'
    }
    It 'credential protection' {
        (Get-VerdictWDigest 1).Status | Should -Be 'FAIL'
        (Get-VerdictWDigest $null).Status | Should -Be 'PASS'
        (Get-VerdictLsaProtection 1).Status | Should -Be 'PASS'
        (Get-VerdictLsaProtection 2).Status | Should -Be 'PASS'
        (Get-VerdictLsaProtection $null).Status | Should -Be 'WARN'
        (Get-VerdictUac 0 5).Status | Should -Be 'FAIL'
        (Get-VerdictUac 1 0).Status | Should -Be 'WARN'
        (Get-VerdictUac 1 5).Status | Should -Be 'PASS'
    }
    It 'NTLM level <L> is <Expected>' -TestCases @(
        @{ L = 5; Expected = 'PASS' }, @{ L = 3; Expected = 'WARN' }, @{ L = $null; Expected = 'WARN' }, @{ L = 1; Expected = 'FAIL' }
    ) {
        param($L, $Expected)
        (Get-VerdictNtlm $L).Status | Should -Be $Expected
    }
    It 'WinRM' {
        (Get-VerdictWinRm $false $null $null).Status | Should -Be 'NA'
        (Get-VerdictWinRm $true $null $null).Status | Should -Be 'WARN'
        (Get-VerdictWinRm $true 'true' 'false').Status | Should -Be 'FAIL'
        (Get-VerdictWinRm $true 0 1).Status | Should -Be 'WARN'
        (Get-VerdictWinRm $true 'false' 'false').Status | Should -Be 'PASS'
    }
    It 'legacy TLS' {
        (Get-VerdictTlsLegacy @{ 'SSL 2.0' = 'default'; 'SSL 3.0' = 'enabled'; 'TLS 1.0' = 'disabled'; 'TLS 1.1' = 'disabled' }).Status | Should -Be 'FAIL'
        (Get-VerdictTlsLegacy @{ 'SSL 2.0' = 'default'; 'SSL 3.0' = 'default'; 'TLS 1.0' = 'default'; 'TLS 1.1' = 'disabled' }).Status | Should -Be 'WARN'
        (Get-VerdictTlsLegacy @{ 'SSL 2.0' = 'disabled'; 'SSL 3.0' = 'disabled'; 'TLS 1.0' = 'disabled'; 'TLS 1.1' = 'disabled' }).Status | Should -Be 'PASS'
    }
    It 'LLMNR and script block logging' {
        (Get-VerdictLlmnr 0).Status | Should -Be 'PASS'
        (Get-VerdictLlmnr $null).Status | Should -Be 'WARN'
        (Get-VerdictScriptBlockLogging 1).Status | Should -Be 'PASS'
        (Get-VerdictScriptBlockLogging $null).Status | Should -Be 'WARN'
    }
    It 'pending reboot' {
        (Get-VerdictPendingReboot @()).Status | Should -Be 'PASS'
        (Get-VerdictPendingReboot @('Windows Update')).Status | Should -Be 'WARN'
    }
}

Describe 'Input validation' {
    It 'splits comma lists from -File style and array style input' {
        $ids = Split-IdList @('a,b', ' c ')
        $ids | Should -Be @('a', 'b', 'c')
        # Used by assignment in the script, which keeps an empty/1-item array.
        $none = Split-IdList @()
        $none.Count | Should -Be 0
        $one = Split-IdList @('only')
        $one.Count | Should -Be 1
        $nul = Split-IdList $null
        $nul.Count | Should -Be 0
    }
    It 'finds unknown ids (a typo must not weaken a gate)' {
        Find-UnknownId @('firewall', 'firewal') @($script:CheckMeta.Keys) | Should -Be 'firewal'
        Find-UnknownId @('firewall') @($script:CheckMeta.Keys) | Should -BeNullOrEmpty
    }
    It 'webhook URL <U> valid=<Ok>' -TestCases @(
        @{ U = 'https://hooks.example.com/T0K3N'; Ok = $true }
        @{ U = 'http://hooks.example.com/x'; Ok = $false }
        @{ U = 'https://'; Ok = $false }
        @{ U = 'https://a b'; Ok = $false }
        @{ U = 'https://a"b'; Ok = $false }
        @{ U = "https://a`nb"; Ok = $false }
    ) {
        param($U, $Ok)
        Test-WebhookUrl $U | Should -Be $Ok
    }
}

Describe 'Policy files' {
    It 'parses KEY=INTEGER with comments and whitespace' {
        $h = Read-PolicyLine @('# c', '', ' DISK_WARN = 60 # inline', 'DISK_FAIL=85') @($script:PolicyDefaults.Keys)
        $h['DISK_WARN'] | Should -Be 60
        $h['DISK_FAIL'] | Should -Be 85
    }
    It 'rejects unknown keys, non-integers and junk, citing the line number only' {
        { Read-PolicyLine @('NOPE=1') @($script:PolicyDefaults.Keys) } | Should -Throw '*line 1*'
        { Read-PolicyLine @('', 'DISK_WARN=abc') @($script:PolicyDefaults.Keys) } | Should -Throw '*line 2*'
        { Read-PolicyLine @('secret-content-here') @($script:PolicyDefaults.Keys) } | Should -Throw '*line 1*'
        try { Read-PolicyLine @('secret-content-here') @($script:PolicyDefaults.Keys) } catch { $_.Exception.Message | Should -Not -Match 'secret' }
        { Read-PolicyLine @('DISK_WARN=1234567890') @($script:PolicyDefaults.Keys) } | Should -Throw
    }
    It 'flags WARN greater than FAIL' {
        $p = [ordered]@{ DISK_WARN = 90; DISK_FAIL = 80 }
        Find-PolicyOrderError $p | Should -Match 'DISK_WARN'
        Find-PolicyOrderError $script:PolicyDefaults | Should -BeNullOrEmpty
    }
    It 'the example policy documents every key with its default' {
        $h = Read-PolicyLine @(Get-Content (Join-Path $script:RepoRoot 'config/winserver-audit.example.conf')) @($script:PolicyDefaults.Keys)
        @($h.Keys | Sort-Object) | Should -Be @($script:PolicyDefaults.Keys | Sort-Object)
        foreach ($k in $script:PolicyDefaults.Keys) { $h[$k] | Should -Be $script:PolicyDefaults[$k] -Because $k }
    }
    It 'role profile <Name> parses and keeps WARN <= FAIL' -TestCases @(
        @{ Name = 'web' }, @{ Name = 'database' }, @{ Name = 'bastion' }
    ) {
        param($Name)
        $over = Read-PolicyLine @(Get-Content (Join-Path $script:RepoRoot "config/roles/$Name.conf")) @($script:PolicyDefaults.Keys)
        $merged = [ordered]@{}
        foreach ($k in $script:PolicyDefaults.Keys) { $merged[$k] = $script:PolicyDefaults[$k] }
        foreach ($k in $over.Keys) { $merged[$k] = $over[$k] }
        Find-PolicyOrderError $merged | Should -BeNullOrEmpty
    }
}

Describe 'ACL helpers' {
    It 'flags write access for broad groups only' {
        $aces = @([pscustomobject]@{ Sid = 'S-1-5-32-545'; Allow = $true; Mask = 0x120089 })
        Test-BroadWriteAce $aces | Should -BeFalse
        $aces += [pscustomobject]@{ Sid = 'S-1-5-11'; Allow = $true; Mask = 0x1301BF }
        Test-BroadWriteAce $aces | Should -BeTrue
    }
    It 'ignores admins, SYSTEM and Deny ACEs' {
        Test-BroadWriteAce @([pscustomobject]@{ Sid = 'S-1-5-32-544'; Allow = $true; Mask = 0x1F01FF }) | Should -BeFalse
        Test-BroadWriteAce @([pscustomobject]@{ Sid = 'S-1-1-0'; Allow = $false; Mask = 0x1F01FF }) | Should -BeFalse
    }
    It 'honours a custom mask (CreateFiles only for directories)' {
        $append = @([pscustomobject]@{ Sid = 'S-1-5-11'; Allow = $true; Mask = 0x4 })
        Test-BroadWriteAce $append 0x2 | Should -BeFalse
        Test-BroadWriteAce $append | Should -BeTrue
    }
}

Describe 'Output safety' {
    It 'replaces control characters, including ESC and C1 CSI' {
        $s = ConvertTo-SafeText ("a$([char]27)[31mb`r`nc" + [char]0x9b + 'd')
        $s | Should -Not -Match '[\x00-\x1f\x7f-\x9f]'
        $s | Should -Be 'a?[31mb  c?d'
    }
    It 'produces JSON strings that round-trip' {
        $nasty = "q`"uote \back <tag> & `t tab " + [char]0x1b + ' ' + [char]0xE9
        $j = ConvertTo-JsonString $nasty
        $j | Should -Match '^"[\x20-\x7e]*"$'
        ('{"v":' + $j + '}' | ConvertFrom-Json).v | Should -Be (ConvertTo-SafeText $nasty)
    }
    It 'escapes HTML and Markdown' {
        ConvertTo-HtmlText '<script>"x"</script>' | Should -Not -Match '<script>'
        ConvertTo-MarkdownText 'a|b' | Should -Be 'a\|b'
    }
}

Describe 'Drift' {
    It 'computes regressed, improved, new and removed' {
        $base = [ordered]@{ a = 'PASS'; b = 'FAIL'; c = 'WARN'; gone = 'PASS' }
        $cur = [ordered]@{ a = 'FAIL'; b = 'PASS'; c = 'WARN'; fresh = 'PASS' }
        $d = Compare-Baseline $cur $base
        @($d.Regressed).Count | Should -Be 1
        $d.Regressed[0].id | Should -Be 'a'
        @($d.Improved)[0].id | Should -Be 'b'
        @($d.New) | Should -Be @('fresh')
        @($d.Removed)[0].id | Should -Be 'gone'
    }
    It 'NA and PASS rank the same (not drift)' {
        $d = Compare-Baseline ([ordered]@{ a = 'NA' }) ([ordered]@{ a = 'PASS' })
        @($d.Regressed).Count + @($d.Improved).Count | Should -Be 0
    }
    It 'reads JSON and JSONL baselines' {
        $json = '{"tool":{},"results":[{"id":"firewall","status":"FAIL"},{"id":"smb1","status":"PASS"}]}'
        $m = ConvertFrom-BaselineText $json
        $m['firewall'] | Should -Be 'FAIL'
        $m.Count | Should -Be 2
        $jsonl = "{`"id`":`"firewall`",`"status`":`"WARN`"}`n{`"id`":`"smb1`",`"status`":`"PASS`"}"
        (ConvertFrom-BaselineText $jsonl)['firewall'] | Should -Be 'WARN'
    }
    It 'drops entries with invalid ids or statuses' {
        $m = ConvertFrom-BaselineText '{"results":[{"id":"Bad Id","status":"PASS"},{"id":"x","status":"MAYBE"}]}'
        $m.Count | Should -Be 0
    }
}

Describe 'Results, exit codes and serialisers' {
    BeforeEach {
        Reset-ResultList
    }
    It 'exit code honours -Strict, -Ignore and -FailOn' {
        Add-Result 'firewall' (New-Verdict PASS 'ok')
        Add-Result 'rdp-port' (New-Verdict WARN 'default port')
        Get-ExitCode $false $false | Should -Be 0
        Get-ExitCode $true $false | Should -Be 1
        $script:FailOnIds = @('rdp-port')
        Get-ExitCode $false $false | Should -Be 1
    }
    It 'ignored FAIL does not gate but stays in the output' {
        $script:IgnoreIds = @('smb1')
        Add-Result 'smb1' (New-Verdict FAIL 'on')
        Get-ExitCode $true $false | Should -Be 0
        $script:Results[0].ignored | Should -BeTrue
    }
    It 'NA never gates' {
        Add-Result 'openssh-password-auth' (New-Verdict NA 'not installed')
        Get-ExitCode $true $false | Should -Be 0
    }
    It 'drift gates only with -FailOnDrift' {
        Add-Result 'firewall' (New-Verdict PASS 'ok')
        $script:Drift = [pscustomobject]@{ Regressed = @([pscustomobject]@{ id = 'x'; from = 'PASS'; to = 'WARN' }); Improved = @(); New = @(); Removed = @() }
        Get-ExitCode $false $false | Should -Be 0
        Get-ExitCode $false $true | Should -Be 1
    }
    It 'JSON document has the schema shape and survives hostile host data' {
        Add-Result 'unquoted-service-paths' (New-Verdict FAIL ("svc$([char]27)[2J<x>`"q`"")) "services=a`tb"
        Add-Result 'firewall' (New-Verdict PASS 'ok') 'Domain:enabled=True'
        $script:Drift = Compare-Baseline ([ordered]@{ firewall = 'PASS'; 'unquoted-service-paths' = 'FAIL' }) ([ordered]@{ firewall = 'PASS'; 'unquoted-service-paths' = 'PASS' })
        $doc = Get-JsonDocument 1 '20261205_101010' "host$([char]27)" 'base.json' | ConvertFrom-Json
        $doc.tool.name | Should -Be 'winserver-audit'
        $doc.hostname | Should -Be 'host?'
        $doc.summary.fail | Should -Be 1
        $doc.exit_code | Should -Be 1
        @($doc.results).Count | Should -Be 2
        $doc.results[0].message | Should -Not -Match ([string][char]27)
        @($doc.results[1].cis) | Should -Be @('9')
        @($doc.drift.regressed)[0].id | Should -Be 'unquoted-service-paths'
        $props = @($doc.results[0].PSObject.Properties.Name)
        $props | Should -Be @('id', 'test', 'status', 'severity', 'message', 'remediation', 'cis', 'evidence', 'ignored')
    }
    It 'JSON with no CIS refs emits an empty array' {
        Add-Result 'pending-reboot' (New-Verdict PASS 'none')
        $doc = Get-JsonDocument 0 '20261205_101010' 'h' '' | ConvertFrom-Json
        @($doc.results[0].cis).Count | Should -Be 0
        $doc.PSObject.Properties.Name | Should -Not -Contain 'drift'
    }
    It 'JSONL has one self-contained object per result' {
        Add-Result 'firewall' (New-Verdict PASS 'ok')
        Add-Result 'smb1' (New-Verdict FAIL 'on')
        $lines = @((Get-JsonlDocument '20261205_101010' 'h') -split "`n")
        $lines.Count | Should -Be 2
        foreach ($l in $lines) { ($l | ConvertFrom-Json).hostname | Should -Be 'h' }
    }
    It 'SARIF is a valid 2.1.0 envelope with suppressions for ignored results' {
        $script:IgnoreIds = @('smb1')
        Add-Result 'smb1' (New-Verdict FAIL 'on')
        $s = Get-SarifDocument | ConvertFrom-Json
        $s.version | Should -Be '2.1.0'
        $s.runs[0].results[0].level | Should -Be 'error'
        $s.runs[0].results[0].suppressions[0].kind | Should -Be 'external'
    }
    It 'HTML and Markdown escape findings' {
        Add-Result 'unquoted-service-paths' (New-Verdict FAIL '<img src=x onerror=alert(1)>|pipe')
        Get-HtmlDocument '20261205_101010' 'h' | Should -Not -Match '<img'
        Get-MarkdownDocument '20261205_101010' 'h' '' | Should -Match '\\\|pipe'
    }
    It 'webhook payload carries only WARN/FAIL findings and no evidence' {
        Add-Result 'firewall' (New-Verdict PASS 'ok') 'secret-evidence'
        Add-Result 'smb1' (New-Verdict FAIL 'on') 'secret-evidence'
        $p = Get-WebhookPayload 'h' '20261205_101010'
        $p | Should -Not -Match 'secret-evidence'
        $o = $p | ConvertFrom-Json
        @($o.findings).Count | Should -Be 1
        $o.findings[0].id | Should -Be 'smb1'
    }
}

Describe 'Metadata and source hygiene' {
    BeforeAll {
        $script:Src = Get-Content -Raw $script:ScriptPath
    }
    It 'every check id is kebab-case with a valid severity and a remediation' {
        foreach ($id in $script:CheckMeta.Keys) {
            $id | Should -Match '^[a-z0-9-]+$'
            $script:CheckMeta[$id].sev | Should -BeIn @('critical', 'high', 'medium', 'low', 'info')
            $script:CheckMeta[$id].rem | Should -Not -BeNullOrEmpty
            $script:CheckMeta[$id].name | Should -Not -BeNullOrEmpty
        }
    }
    It 'every check id is actually emitted by a live check' {
        foreach ($id in $script:CheckMeta.Keys) {
            $script:Src | Should -Match ("Add-(Threshold)?Result '" + [regex]::Escape($id) + "'") -Because $id
        }
    }
    It 'every emitted id is declared' {
        $emitted = [regex]::Matches($script:Src, "Add-(?:Threshold)?Result '([a-z0-9-]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        foreach ($id in $emitted) { $script:CheckMeta.Keys | Should -Contain $id }
    }
    It 'remediable ids are declared check ids with a plan' {
        foreach ($id in $script:REMEDIABLE_IDS) {
            $script:CheckMeta.Keys | Should -Contain $id
            Get-RemediationPlan $id | Should -Not -BeNullOrEmpty
        }
    }
    It 'the script is ASCII-only (Windows PowerShell 5.1 reads BOM-less files as ANSI)' {
        $bytes = [IO.File]::ReadAllBytes((Resolve-Path $script:ScriptPath))
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }
    It 'docs/checks.md documents every check id' {
        $doc = Get-Content -Raw (Join-Path $script:RepoRoot 'docs/checks.md')
        foreach ($id in $script:CheckMeta.Keys) { $doc | Should -Match ('`' + [regex]::Escape($id) + '`') -Because $id }
    }
}

Describe 'CLI contract' {
    BeforeAll {
        $script:Exe = (Get-Process -Id $PID).Path
        function Invoke-Cli {
            # Windows PowerShell 5.1 turns a child's stderr into error records,
            # which Pester would count as a failure; only the exit code matters.
            $ErrorActionPreference = 'Continue'
            $null = & $script:Exe -NoLogo -NoProfile -NonInteractive -File $script:ScriptPath @args 2>&1
            $LASTEXITCODE
        }
    }
    It '-Version, -ListChecks and -Help exit 0' {
        $v = @(& $script:Exe -NoProfile -File $script:ScriptPath -Version)
        $LASTEXITCODE | Should -Be 0
        $v[0] | Should -Match '^winserver-audit \d+\.\d+\.\d+'
        $l = @(& $script:Exe -NoProfile -File $script:ScriptPath -ListChecks)
        $LASTEXITCODE | Should -Be 0
        ($l -join "`n") | Should -Match 'firewall'
        $null = & $script:Exe -NoProfile -File $script:ScriptPath -Help
        $LASTEXITCODE | Should -Be 0
    }
    It 'usage error <Case> exits 2 before auditing' -TestCases @(
        @{ Case = 'unknown flag'; A = @('-DefinitelyNotAFlag') }
        @{ Case = 'unknown -FailOn id'; A = @('-FailOn', 'not-a-check') }
        @{ Case = 'unknown -Ignore id in a list'; A = @('-Ignore', 'firewall,firewal') }
        @{ Case = 'http webhook'; A = @('-Webhook', 'http://example.com') }
        @{ Case = 'two output formats'; A = @('-Json', '-Sarif') }
        @{ Case = 'bad -WebhookOn'; A = @('-WebhookOn', 'sometimes') }
        @{ Case = '-FailOnDrift without -Baseline'; A = @('-FailOnDrift') }
        @{ Case = '-RemediateOnly non-remediable'; A = @('-Remediate', '-RemediateOnly', 'firewall') }
    ) {
        param($Case, $A)
        Invoke-Cli @A | Select-Object -Last 1 | Should -Be 2 -Because $Case
    }
    It 'GNU-style usage error <Case> exits 2 before auditing' -TestCases @(
        @{ Case = 'unknown long flag'; A = @('--definitely-not-a-flag') }
        @{ Case = 'unknown --fail-on id'; A = @('--fail-on', 'not-a-check') }
        @{ Case = 'unknown --ignore id (= form)'; A = @('--ignore=firewall,firewal') }
        @{ Case = 'http webhook'; A = @('--webhook', 'http://example.com') }
        @{ Case = 'two output formats'; A = @('--json', '--sarif') }
        @{ Case = '--fail-on-drift without --baseline'; A = @('--fail-on-drift') }
        @{ Case = 'value given to a switch'; A = @('--strict=yes') }
    ) {
        param($Case, $A)
        Invoke-Cli @A | Select-Object -Last 1 | Should -Be 2 -Because $Case
    }
    It '--version, --list-checks, -h and --help exit 0 under -File' {
        $v = @(& $script:Exe -NoProfile -File $script:ScriptPath --version)
        $LASTEXITCODE | Should -Be 0
        $v[0] | Should -Match '^winserver-audit \d+\.\d+\.\d+'
        $l = @(& $script:Exe -NoProfile -File $script:ScriptPath --list-checks)
        $LASTEXITCODE | Should -Be 0
        ($l -join "`n") | Should -Match 'firewall'
        foreach ($h in '-h', '--help') {
            $null = & $script:Exe -NoProfile -File $script:ScriptPath $h
            $LASTEXITCODE | Should -Be 0 -Because $h
        }
    }
    It 'GNU-style options work when the script is invoked from a PowerShell prompt' {
        # "& script --opt value" binds every token positionally; the script must
        # rebuild the order rather than treat "--list-checks" as a report path.
        $ErrorActionPreference = 'Continue'
        $p = (Resolve-Path $script:ScriptPath).Path.Replace("'", "''")
        $l = @(& $script:Exe -NoProfile -NonInteractive -Command "& '$p' --list-checks; exit `$LASTEXITCODE")
        $LASTEXITCODE | Should -Be 0
        ($l -join "`n") | Should -Match 'firewall'
        $null = & $script:Exe -NoProfile -NonInteractive -Command "& '$p' --json --no-report --fail-on not-a-check; exit `$LASTEXITCODE" 2>&1
        $LASTEXITCODE | Should -Be 2
    }
}

Describe 'Resolve-LongOption' {
    BeforeAll {
        function New-Opt { @{ Output = $null; Ignore = $null; FailOn = $null; Baseline = $null; Policy = $null; Webhook = $null; WebhookOn = $null; RemediateOnly = $null; Json = $false; Strict = $false; NoReport = $false } }
    }
    It 'parses --opt value, --opt=value and switches from $args (powershell -File)' {
        $r = Resolve-LongOption (New-Opt) @('--output=r.txt', '--strict', '--policy', 'web.conf', '--json')
        $r.Error | Should -BeNullOrEmpty
        @($r.Rest).Count | Should -Be 0
        $r.Options.Output | Should -Be 'r.txt'
        $r.Options.Policy | Should -Be 'web.conf'
        $r.Options.Strict | Should -BeTrue
        $r.Options.Json | Should -BeTrue
    }
    It 'rebuilds the token order when options were bound positionally (& script)' {
        $o = New-Opt
        # & script --json --ignore a,b --output r.txt --no-report
        $o.Output = '--json'; $o.Ignore = @('--ignore'); $o.FailOn = @('a', 'b'); $o.Baseline = '--output'; $o.Policy = 'r.txt'; $o.Webhook = '--no-report'
        $r = Resolve-LongOption $o @()
        $r.Error | Should -BeNullOrEmpty
        @($r.Rest).Count | Should -Be 0
        $r.Options.Json | Should -BeTrue
        $r.Options.NoReport | Should -BeTrue
        $r.Options.Output | Should -Be 'r.txt'
        (Split-IdList $r.Options.Ignore) -join ',' | Should -Be 'a,b'
        $r.Options.FailOn | Should -BeNullOrEmpty
        $r.Options.Policy | Should -BeNullOrEmpty
        $r.Options.Webhook | Should -BeNullOrEmpty
    }
    It 'leaves PowerShell-style values alone' {
        $o = New-Opt; $o.Output = 'r.txt'; $o.Ignore = @('rdp-port')
        $r = Resolve-LongOption $o @()
        $r.Options.Output | Should -Be 'r.txt'
        $r.Options.Ignore | Should -Be @('rdp-port')
        @($r.Rest).Count | Should -Be 0
    }
    It 'reports <Case>' -TestCases @(
        @{ Case = 'a missing value'; A = @('--baseline'); Err = 'requires a value' }
        @{ Case = 'a value followed by another option'; A = @('--policy', '--json'); Err = 'requires a value' }
        @{ Case = 'a value on a switch'; A = @('--json=1'); Err = 'takes no value' }
        @{ Case = 'a repeated value option'; A = @('--output', 'a', '--output', 'b'); Err = 'more than once' }
    ) {
        param($Case, $A, $Err)
        (Resolve-LongOption (New-Opt) $A).Error | Should -Match $Err -Because $Case
    }
    It 'passes unknown tokens through for the caller to reject' {
        $r = Resolve-LongOption (New-Opt) @('--bogus', 'stray')
        $r.Rest | Should -Be @('--bogus', 'stray')
    }
    It 'Split-IdList accepts commas and the space PowerShell inserts' {
        (Split-IdList @('a b,c')) -join ',' | Should -Be 'a,b,c'
    }
}
