#!/usr/bin/env pwsh
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$candidate = 'c85fca6e715412fd9c242ae27748fbab7933dfbf'
$candidateTree = 'dcec2aaf203ead935f60a75e407e8562fc29b051'
$candidateParent = '94c6f146e533cd10bd375aae5d6a34b5baa9d2a6'
$bundleDigest = 'db98a2e1bbdda7eabc7f4d5f76e80c74656b74a6c570e088d8b830757b0f3bd7'
$bundleLength = 1714
$branch = 'verification/pr91-security-boundary-proof-20261214'
$repository = 'skyRolly/third-person-readable-maps'
$evidence = Join-Path $env:RUNNER_TEMP 'pr91-security-boundary-windows-proof'
$source = Join-Path $env:RUNNER_TEMP 'pr91-security-boundary-windows-source'
$temporary = Join-Path $env:RUNNER_TEMP 'pr91-security-boundary-windows-temp'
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
    if (-not $process.WaitForExit(420000)) {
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
    $node = (Get-Command node -CommandType Application | Select-Object -First 1).Source
    if ((& $node --version).Trim() -ne 'v24.12.0') { throw 'Unexpected Node version.' }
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
    [void](Git @('-C', $source, '-c', 'credential.helper=', '-c', 'http.extraheader=', 'fetch', '--quiet', '--no-tags', 'origin', '+refs/heads/*:refs/remotes/origin/*') $temporary)
    [void](Git @('-C', $source, 'bundle', 'verify', $bundle) $temporary)
    [void](Git @('-C', $source, 'fetch', '--quiet', '--no-tags', '--no-write-fetch-head', $bundle,
                 'refs/heads/review-local/pr91-ci-separated-20261214:refs/proof/pr91-security-boundary') $temporary)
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

    $network = Invoke-Trusted $python @('-I', '-S', '-B', '-X', 'utf8',
        (Join-Path $env:GITHUB_WORKSPACE 'scripts/observe_security_boundary.py'),
        '--source', $source, '--temporary', $temporary, '--evidence', $evidence) $source
    $networkPath = Join-Path $evidence 'security-boundary-network.log'
    [System.IO.File]::WriteAllText($networkPath, $network.stdout + $network.stderr, [System.Text.UTF8Encoding]::new($false))
    $record.network_observation_exit = $network.exit
    $record.network_observation_log_sha256 = (Get-FileHash -LiteralPath $networkPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($network.exit -ne 0) { throw 'The bounded security boundary observation failed.' }
    if ((Get-Service -Name MpsSvc).Status -ne 'Running') { throw 'Windows Firewall service is unavailable.' }
    $profiles = @(Get-NetFirewallProfile | Select-Object Name, Enabled)
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
    foreach ($program in @($python, $script:git, $node)) {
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
    $controls = @(
        @{ pattern = 'test_observed_security_runs.py'; count = 15 },
        @{ pattern = 'test_critical_reachability_workflow.py'; count = 7 },
        @{ pattern = 'test_issue45_review_validation.py'; count = 18 },
        @{ pattern = 'test_dependency_split_workflow_contract.py'; count = 13 },
        @{ pattern = 'test_monitoring_publication_2026_12_14.py'; count = 2 },
        @{ pattern = 'test_monitoring_timeout_followup_2026_12_14.py'; count = 2 }
    )
    $record.controls = @()
    foreach ($control in $controls) {
        $observed = Invoke-Trusted $python @('-I', '-S', '-B', '-X', 'utf8', '-m', 'unittest', 'discover',
                                             '-s', 'tests', '-p', $control.pattern, '-v') $source
        $observedLog = $observed.stdout + $observed.stderr
        $observedPath = Join-Path $evidence ($control.pattern -replace '\.py$', '.log')
        [System.IO.File]::WriteAllText($observedPath, $observedLog, [System.Text.UTF8Encoding]::new($false))
        $record.controls += [ordered]@{ pattern = $control.pattern; expected = $control.count;
            exit = $observed.exit; log_sha256 = (Get-FileHash -LiteralPath $observedPath -Algorithm SHA256).Hash.ToLowerInvariant() }
        if ($observed.exit -ne 0 -or $observedLog -notmatch ('(?m)^Ran ' + $control.count + ' tests? in [0-9.]+s\r?$') -or
            $observedLog -notmatch '(?m)^OK\r?$') { throw 'The security boundary controls did not all pass.' }
    }
    $transport = Invoke-Trusted $node @('tests/test_security_artifact_transport.js') $source
    $transportPath = Join-Path $evidence 'test_security_artifact_transport.log'
    [System.IO.File]::WriteAllText($transportPath, $transport.stdout + $transport.stderr, [System.Text.UTF8Encoding]::new($false))
    $record.transport_exit = $transport.exit
    $record.transport_log_sha256 = (Get-FileHash -LiteralPath $transportPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($transport.exit -ne 0 -or $transport.stdout -notmatch 'Nine synthetic artifact transport controls passed without network or real credentials\.') {
        throw 'The synthetic artifact transport controls did not pass.'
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
