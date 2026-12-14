#!/usr/bin/env pwsh
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$candidate = '6e2e8d73818bdf67f8984c94884037723e3a8dba'
$candidateTree = '8e9d2f461f956b96eef14ea731c2468339f62a83'
$candidateParent = '5c89d28bda873b440315155def18290b9aefd218'
$bundleDigest = '1758a4dcbccfd6f2f8a753f2a051ddedefc4112390b1fcc452b22aeddcb736c8'
$bundleLength = 1383
$branch = 'verification/pr91-reconciled-proof-20261214'
$repository = 'skyRolly/third-person-readable-maps'
$evidence = Join-Path $env:RUNNER_TEMP 'pr91-reconciled-windows-proof'
$source = Join-Path $env:RUNNER_TEMP 'pr91-reconciled-windows-source'
$temporary = Join-Path $env:RUNNER_TEMP 'pr91-reconciled-windows-temp'
$bundle = Join-Path $env:GITHUB_WORKSPACE 'verification/main-historical-ci-evidence.bundle'
$rules = @()
$profiles = @()
$sourceLocked = $false
$exitCode = 1
New-Item -ItemType Directory -Path $evidence, $temporary -ErrorAction Stop | Out-Null
$record = [ordered]@{
    schema = 1
    started_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    candidate = $candidate
    candidate_tree = $candidateTree
    candidate_parent = $candidateParent
    controller_commit = $env:GITHUB_SHA
    repository = $repository
    controller_ref = $env:GITHUB_REF
    event = $env:GITHUB_EVENT_NAME
    status = 'preparing'
    publication_ready = $false
    scope = 'Targeted native Windows ordinary tests at the exact integrated coordinator source. This is not a PR event, security acceptance, or release authorization.'
}

function Invoke-Trusted([string]$Executable, [string[]]$Arguments, [string]$Directory) {
    $info = [System.Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Executable
    $info.WorkingDirectory = $Directory
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $info.Environment.Clear()
    foreach ($key in $script:childEnvironment.Keys) { $info.Environment[$key] = $script:childEnvironment[$key] }
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $info
    if (-not $process.Start()) { throw 'Could not start the trusted child process.' }
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(180000)) {
        $process.Kill($true)
        if (-not $process.WaitForExit(10000)) { throw 'Timed-out child cleanup was not confirmed.' }
        throw 'The trusted child exceeded its deadline.'
    }
    $out = $stdout.GetAwaiter().GetResult()
    $err = $stderr.GetAwaiter().GetResult()
    return [pscustomobject]@{ exit = $process.ExitCode; stdout = $out; stderr = $err }
}

function Git([string[]]$Arguments, [string]$Directory) {
    $result = Invoke-Trusted $script:git $Arguments $Directory
    if ($result.exit -ne 0) { throw ('Git failed: ' + $result.stderr) }
    return $result.stdout.Trim()
}

try {
    if (-not $IsWindows -or $env:RUNNER_ARCH -ne 'X64' -or
        $env:GITHUB_REPOSITORY -ne $repository -or $env:GITHUB_REF -ne "refs/heads/$branch" -or
        $env:GITHUB_EVENT_NAME -ne 'push') { throw 'Unexpected proof host or event.' }
    $script:git = (Resolve-Path -LiteralPath (Join-Path $env:ProgramFiles 'Git/bin/git.exe')).Path
    $python = (Resolve-Path -LiteralPath $env:PROOF_PYTHON).Path
    $system = Join-Path $env:SystemRoot 'System32'
    $script:childEnvironment = @{
        SYSTEMROOT = $env:SystemRoot; WINDIR = $env:WINDIR
        PATH = ((Split-Path $script:git), (Split-Path $python), $system) -join ';'
        TEMP = $temporary; TMP = $temporary; HOME = $temporary
        GIT_CONFIG_NOSYSTEM = '1'; GIT_CONFIG_GLOBAL = 'NUL'
        GIT_TERMINAL_PROMPT = '0'; GCM_INTERACTIVE = 'never'
        GIT_OPTIONAL_LOCKS = '0'; PYTHONDONTWRITEBYTECODE = '1'
    }
    $record.git_sha256 = (Get-FileHash -LiteralPath $script:git -Algorithm SHA256).Hash.ToLowerInvariant()
    $record.python_sha256 = (Get-FileHash -LiteralPath $python -Algorithm SHA256).Hash.ToLowerInvariant()
    if ((Get-Item -LiteralPath $bundle).Length -ne $bundleLength -or
        (Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash.ToLowerInvariant() -ne $bundleDigest) {
        throw 'The main-fix bundle bytes do not match.'
    }
    $record.bundle_sha256 = $bundleDigest
    $controller = Git @('-C', $env:GITHUB_WORKSPACE, 'rev-parse', 'HEAD') $env:GITHUB_WORKSPACE
    if ($controller -ne $env:GITHUB_SHA) { throw 'The controller checkout differs from the event.' }
    $version = Invoke-Trusted $python @('-I', '-S', '-B', '-c', 'import platform; print(platform.python_version())') $temporary
    if ($version.exit -ne 0 -or $version.stdout.Trim() -ne '3.15.2') { throw 'Unexpected Python version.' }
    $record.python_version = $version.stdout.Trim()
    [void](Git @('-c', 'credential.helper=', '-c', 'http.extraheader=', 'clone', '--quiet', '--no-checkout',
                 '--single-branch', '--branch', 'main',
                 "https://github.com/$repository.git", $source) $temporary)
    [void](Git @('-C', $source, '-c', 'credential.helper=', '-c', 'http.extraheader=', 'fetch', '--quiet', '--no-tags', 'origin',
                 'refs/heads/fix/coordinator-windows-evidence-staging-20261214:refs/proof/staging') $temporary)
    [void](Git @('-C', $source, 'bundle', 'verify', $bundle) $temporary)
    [void](Git @('-C', $source, 'fetch', '--quiet', '--no-tags', '--no-write-fetch-head', $bundle,
                 'refs/heads/review-local/pr91-main-reconciled-20261214:refs/proof/pr91-reconciled') $temporary)
    [void](Git @('-C', $source, 'config', 'core.autocrlf', 'false') $temporary)
    [void](Git @('-C', $source, 'config', 'core.longpaths', 'true') $temporary)
    [void](Git @('-C', $source, 'config', 'core.ignorecase', 'false') $temporary)
    [System.IO.File]::WriteAllText((Join-Path $source '.git/info/attributes'), "* -text`n", [System.Text.Encoding]::ASCII)
    [void](Git @('-C', $source, 'checkout', '--quiet', '--detach', $candidate) $temporary)
    $identity = Git @('-C', $source, 'show', '-s', '--format=%H %T %P', 'HEAD') $temporary
    if ($identity -ne "$candidate $candidateTree $candidateParent") { throw 'Candidate source identity differs.' }
    $record.actual_checkout = $identity
    if ((Git @('-C', $source, 'status', '--porcelain=v1', '-uall', '--ignored=matching') $temporary) -ne '') {
        throw 'The checked out candidate contains extra or changed inputs.'
    }

    if ((Get-Service -Name MpsSvc).Status -ne 'Running') { throw 'Windows Firewall service is unavailable.' }
    $profiles = @(Get-NetFirewallProfile | Select-Object Name, Enabled)
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
    foreach ($program in @($python, $script:git)) {
        $name = 'main-evidence-path-' + [Guid]::NewGuid().ToString('N')
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Program $program -Action Block -Profile Any -Enabled True | Out-Null
        $rules += $name
    }
    $record.outbound_rules = @($rules | ForEach-Object {
        $rule = Get-NetFirewallRule -Name $_
        $application = $rule | Get-NetFirewallApplicationFilter
        [ordered]@{ enabled = [string]$rule.Enabled; direction = [string]$rule.Direction;
                    action = [string]$rule.Action; program = $application.Program }
    })
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $sourceLocked = $true
    & icacls.exe $source /deny "*${sid}:(OI)(CI)(WD,AD,WEA,WA,DE,DC)" /T /C /Q
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the source write-deny ACL.' }
    $record.source_acl = (Get-Acl -LiteralPath $source).Sddl
    $record.source_write_deny = $true
    $record.status = 'observing'
    $validator = Invoke-Trusted $python @('-I', '-S', '-B', '-X', 'utf8', 'scripts/validate_critical_reachability_evidence.py') $source
    $validatorLog = $validator.stdout + $validator.stderr
    $validatorPath = Join-Path $evidence 'validator.log'
    [System.IO.File]::WriteAllText($validatorPath, $validatorLog, [System.Text.UTF8Encoding]::new($false))
    $record.validator_exit = $validator.exit
    $record.validator_log_sha256 = (Get-FileHash -LiteralPath $validatorPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($validator.exit -ne 0 -or $validatorLog -notmatch 'Validated 490 source-bound finding records; 93 focused critical/high occurrences remain blocking\.') {
        throw 'The exact-source evidence validator did not pass.'
    }
    $test = Invoke-Trusted $python @('-I', '-S', '-B', '-X', 'utf8', '-m', 'unittest', 'discover',
                                      '-s', 'tests', '-p', 'test_issue45_review_validation.py', '-v') $source
    $log = $test.stdout + $test.stderr
    $logPath = Join-Path $evidence 'issue45-review-validation.log'
    [System.IO.File]::WriteAllText($logPath, $log, [System.Text.UTF8Encoding]::new($false))
    $record.test_exit = $test.exit
    $record.test_log_sha256 = (Get-FileHash -LiteralPath $logPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($test.exit -ne 0 -or $log -notmatch '(?m)^Ran 18 tests in [0-9.]+s\r?$' -or
        $log -notmatch '(?m)^OK\r?$') { throw 'The selected ordinary tests did not all pass.' }
    $lifecycle = Invoke-Trusted $python @('-I', '-S', '-B', '-X', 'utf8', '-m', 'unittest', 'discover',
                                           '-s', 'tests', '-p', 'test_evidence_lifecycle.py', '-v') $source
    $lifecycleLog = $lifecycle.stdout + $lifecycle.stderr
    $lifecyclePath = Join-Path $evidence 'evidence-lifecycle.log'
    [System.IO.File]::WriteAllText($lifecyclePath, $lifecycleLog, [System.Text.UTF8Encoding]::new($false))
    $record.lifecycle_exit = $lifecycle.exit
    $record.lifecycle_log_sha256 = (Get-FileHash -LiteralPath $lifecyclePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($lifecycle.exit -ne 0 -or $lifecycleLog -notmatch '(?m)^Ran 16 tests in [0-9.]+s\r?$' -or
        $lifecycleLog -notmatch '(?m)^OK\r?$') { throw 'The evidence lifecycle tests did not all pass.' }
    $revisionCode = 'import sys; sys.path.insert(0, "tests"); import unittest; unittest.main(module="test_legacy_verifier_contract", argv=["unittest", "LegacyVerifierContractTests.test_historical_revisions_and_expanded_current_paths_remain_distinct"])'
    $revision = Invoke-Trusted $python @('-I', '-S', '-B', '-X', 'utf8', '-c', $revisionCode) $source
    $revisionLog = $revision.stdout + $revision.stderr
    $revisionPath = Join-Path $evidence 'contract-revision.log'
    [System.IO.File]::WriteAllText($revisionPath, $revisionLog, [System.Text.UTF8Encoding]::new($false))
    $record.revision_exit = $revision.exit
    $record.revision_log_sha256 = (Get-FileHash -LiteralPath $revisionPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($revision.exit -ne 0 -or $revisionLog -notmatch '(?m)^Ran 1 test in [0-9.]+s\r?$' -or
        $revisionLog -notmatch '(?m)^OK\r?$') { throw 'The verifier contract revision test did not pass.' }
    $monitoringChecks = @(
        @{ pattern = 'test_review_followup_round8.py'; count = 12 },
        @{ pattern = 'test_review_followup_round8_lifecycle.py'; count = 6 },
        @{ pattern = 'test_review_followup_round9.py'; count = 14 },
        @{ pattern = 'test_review_followup_round9_lifecycle.py'; count = 4 }
    )
    $record.monitoring_checks = @()
    foreach ($check in $monitoringChecks) {
        $observed = Invoke-Trusted $python @('-I', '-S', '-B', '-X', 'utf8', '-m', 'unittest', 'discover',
                                             '-s', 'tests', '-p', $check.pattern, '-v') $source
        $observedLog = $observed.stdout + $observed.stderr
        $observedPath = Join-Path $evidence ($check.pattern -replace '\.py$', '.log')
        [System.IO.File]::WriteAllText($observedPath, $observedLog, [System.Text.UTF8Encoding]::new($false))
        $record.monitoring_checks += [ordered]@{ pattern = $check.pattern; expected = $check.count;
            exit = $observed.exit; log_sha256 = (Get-FileHash -LiteralPath $observedPath -Algorithm SHA256).Hash.ToLowerInvariant() }
        if ($observed.exit -ne 0 -or $observedLog -notmatch ('(?m)^Ran ' + $check.count + ' tests? in [0-9.]+s\r?$') -or
            $observedLog -notmatch '(?m)^OK\r?$') { throw 'The monitoring lifecycle tests did not all pass.' }
    }
    if ((Git @('-C', $source, 'status', '--porcelain=v1', '-uall', '--ignored=matching') $temporary) -ne '') {
        throw 'The candidate source changed during observation.'
    }
    $record.source_unchanged = $true
    $record.status = 'observation-passed'
    $exitCode = 0
}
catch {
    $record.status = 'setup-or-observation-failed'
    $record.error = $_.Exception.Message
    Write-Host $_.Exception.Message
    $exitCode = 1
}
finally {
    if ($sourceLocked) {
        & icacls.exe $source /remove:d "*$sid" /T /C /Q
        $record.acl_cleanup_exit = $LASTEXITCODE
        if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
    }
    foreach ($name in $rules) {
        try { Remove-NetFirewallRule -Name $name -ErrorAction Stop }
        catch { $record.firewall_cleanup_error = $_.Exception.Message; $exitCode = 1 }
    }
    foreach ($profile in $profiles) {
        try { Set-NetFirewallProfile -Profile $profile.Name -Enabled $profile.Enabled -ErrorAction Stop }
        catch { $record.firewall_profile_cleanup_error = $_.Exception.Message; $exitCode = 1 }
    }
    $record.finished_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    $record.controller_exit = $exitCode
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'result.json') -Encoding utf8
}
exit $exitCode
