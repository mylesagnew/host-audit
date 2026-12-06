@{
    Severity     = @('Error', 'Warning', 'Information')
    ExcludeRules = @(
        # Coloured console output is the point of the default mode; machine
        # formats never use Write-Host (they write straight to stdout).
        'PSAvoidUsingWriteHost',
        # Check helpers take (id, verdict, evidence) positionally by design.
        'PSAvoidUsingPositionalParameters',
        # New-Verdict is a pure constructor and Start-Remediation has its own
        # dry-run / -RemediateApply gate; -WhatIf plumbing would add nothing.
        'PSUseShouldProcessForStateChangingFunctions'
    )
}
