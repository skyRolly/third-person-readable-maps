# Collect the existing coordinator's benign observation contract on Windows.
# These observations do not authorize PR integration or a release.
param(
    [Parameter(Mandatory = $true)][string]$PythonExecutable,
    [Parameter(Mandatory = $true)]
    [ValidateSet('push-head', 'pr-merge-witness')][string]$Event,
    [Parameter(Mandatory = $true)][string]$CheckoutSha
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$PSNativeCommandUseErrorActionPreference = $false

$public = '07d61cd9014ceb8155a55abe8e8baa21b2c052c3'
$candidate = '2b2efd3c928be4ba4f2d4154331c15af70a45bc4'
$witness = '8a06726e7dc32a9860bcbbe81eeb1a1fd76484f3'
$tree = 'a1ba677e52708e82b83e27c35a3c87211fde2278'
$branch = 'verification/round28-native-windows'
$repository = 'skyRolly/third-person-readable-maps'
$expectedRunnerHash = 'cfd88df0750dd7784c327cbe2588a887c439d459b5f8fe3d2a78a694b1d823df'
$bundles = @(
    @{ name = 'round13-local-coordinator.bundle'; bytes = 8345;
       sha256 = '71ffb211cef8a244f464af4ab23249f61957cf3590a176f6934c41ae434681b3';
       refs = @('HEAD:refs/round28-source/round13') },
    @{ name = 'round15-coordinator-review.bundle'; bytes = 10482;
       sha256 = '86ec4d0aa3c6a9e0380c15eb0964381a3fdf96e6cf3447a88cd15e1b7553426a';
       refs = @('HEAD:refs/round28-source/round15') },
    @{ name = 'round16-coordinator-owner-route.bundle'; bytes = 13294;
       sha256 = 'dc96db9663fd17dec8d7a7b115656e035af727e2f1780da139a6daeb9a5f99e5';
       refs = @('HEAD:refs/round28-source/round16') },
    @{ name = 'round17-coordinator-owner-evidence.bundle'; bytes = 5714;
       sha256 = '2616a960b7963faa82c0d269e9f4ed2baccbcfd5fa0c4581c92481d8e4e36d22';
       refs = @('refs/heads/round17/coordinator-owner-evidence:refs/round28-source/candidate',
                'refs/round17/witness/coordinator-pr:refs/round28-source/witness') }
)
$expected = if ($Event -eq 'push-head') { $candidate } else { $witness }
if (-not $IsWindows -or $CheckoutSha -ne $expected) {
    throw 'The observation needs native Windows and the fixed source for this slot.'
}
if ($env:GITHUB_REPOSITORY -ne $repository -or $env:GITHUB_REF -ne "refs/heads/$branch") {
    throw 'This controller is restricted to its separate verification branch.'
}
$python = (Resolve-Path -LiteralPath $PythonExecutable).Path
$git = (Get-Command git.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$slot = Join-Path $env:RUNNER_TEMP "round28-$Event"
$sourceName = if ($Event -eq 'push-head') { 'r28p' } else { 'r28m' }
$source = Join-Path ([System.IO.Path]::GetPathRoot($env:RUNNER_TEMP)) $sourceName
$evidence = Join-Path $slot 'evidence'
$runner = Join-Path $slot 'owner-route.py'
$observation = Join-Path $evidence 'observation'
if ((Test-Path -LiteralPath $slot) -or (Test-Path -LiteralPath $source)) {
    throw 'Refusing to reuse a source or observation directory.'
}
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$transcript = Join-Path $evidence 'controller.log'
Start-Transcript -LiteralPath $transcript -NoClobber | Out-Null
$rules = @()
$sourceLocked = $false
$firewallProfiles = @()
$exitCode = 1
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$record = [ordered]@{
    schema = 1
    status = 'preparing'
    started_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    repository = $repository
    controller_commit = $env:GITHUB_SHA
    source_commit = $CheckoutSha
    candidate_commit = $candidate
    source_tree = $tree
    observation_event = $Event
    workflow_event = $env:GITHUB_EVENT_NAME
    run_id = $env:GITHUB_RUN_ID
    run_attempt = $env:GITHUB_RUN_ATTEMPT
    runner_os = $env:RUNNER_OS
    runner_arch = $env:RUNNER_ARCH
    runner_image = $env:ImageOS
    runner_image_version = $env:ImageVersion
    os_description = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    python_path = $python
    python_sha256 = (Get-FileHash -LiteralPath $python -Algorithm SHA256).Hash.ToLowerInvariant()
    git_path = $git
    git_sha256 = (Get-FileHash -LiteralPath $git -Algorithm SHA256).Hash.ToLowerInvariant()
    scope = 'Native execution of the existing six benign coordinator observations. The PR slot is a local merge witness, not a GitHub pull_request event. No Gradle execution, vulnerability reproduction, credential exercise, dependency submission or integration.'
    boundary_scope = 'Source write-deny ACL and outbound blocks for the two reviewed executable paths during observation. This is not a claim of a hostile same-account sandbox or an immutable volume.'
    publication_ready = $false
}

function Invoke-Git([string[]]$Arguments) {
    & $git @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Git command failed with exit $LASTEXITCODE." }
}

try {
    # Preserve the six existing pairs of paths differing only by letter case.
    New-Item -ItemType Directory -Path $source | Out-Null
    & fsutil.exe file setCaseSensitiveInfo $source enable
    if ($LASTEXITCODE -ne 0) { throw 'The runner did not enable a case-sensitive source directory.' }
    $record.case_sensitivity = (& fsutil.exe file queryCaseSensitiveInfo $source) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the source case-sensitivity state.' }
    $env:GIT_TERMINAL_PROMPT = '0'
    $env:GCM_INTERACTIVE = 'never'
    # Public read only, before the observation boundary; no token is supplied.
    Invoke-Git -Arguments @('-c', 'credential.helper=', '-c', 'http.extraheader=', 'clone',
        '--no-checkout', '--single-branch', '--branch', $branch,
        "https://github.com/$repository.git", $source)
    # Fetch complete public prerequisite objects before importing thin bundles.
    Invoke-Git -Arguments @('-C', $source, 'fetch', '--no-tags', 'origin',
        ($public + ':refs/round28-source/public'))
    $record.public_prerequisite = $public
    $record.source_bundles = @()
    foreach ($specification in $bundles) {
        $bundle = Join-Path $env:GITHUB_WORKSPACE ('verification/round28-sources/' + $specification.name)
        $actualHash = (Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $specification.sha256 -or (Get-Item -LiteralPath $bundle).Length -ne $specification.bytes) {
            throw ('A source bundle does not match its recorded bytes: ' + $specification.name)
        }
        Invoke-Git -Arguments @('-C', $source, 'bundle', 'verify', $bundle)
        $fetchArguments = @('-C', $source, 'fetch', '--no-tags', '--no-write-fetch-head', $bundle) + $specification.refs
        Invoke-Git -Arguments $fetchArguments
        $record.source_bundles += [ordered]@{
            name = $specification.name; sha256 = $actualHash; bytes = $specification.bytes;
            local_refspecs = $specification.refs
        }
    }
    Invoke-Git -Arguments @('-C', $source, 'config', 'core.autocrlf', 'false')
    Invoke-Git -Arguments @('-C', $source, 'config', 'core.longpaths', 'true')
    Invoke-Git -Arguments @('-C', $source, 'config', 'core.ignorecase', 'false')
    # This local override materializes original Git bytes, including text files.
    [System.IO.File]::WriteAllText((Join-Path $source '.git/info/attributes'), "* -text`n",
        [System.Text.Encoding]::ASCII)
    Invoke-Git -Arguments @('-C', $source, 'checkout', '--detach', $CheckoutSha)
    $actual = (& $git -C $source show -s '--format=%H %T %P' HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $actual.StartsWith("$CheckoutSha $tree ")) {
        throw 'The actual checkout identity differs from the selected slot.'
    }
    $record.actual_checkout = $actual
    $runnerSource = Join-Path $source 'scripts/run_coordinator_owner_route.py'
    if ((Get-FileHash -LiteralPath $runnerSource -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedRunnerHash) {
        throw 'The reviewed coordinator runner bytes differ.'
    }
    Copy-Item -LiteralPath $runnerSource -Destination $runner
    $record.route_runner_sha256 = $expectedRunnerHash
    $version = (& $python -I -S -B -c 'import platform; print(platform.python_version())').Trim()
    if ($LASTEXITCODE -ne 0 -or $version -ne '3.15.2') { throw 'The actual Python version differs.' }
    $record.python_version = $version

    # Ephemeral machine boundaries apply only after all source acquisition.
    $firewallProfiles = @(Get-NetFirewallProfile | Select-Object Name, Enabled)
    if ((Get-Service -Name MpsSvc).Status -ne 'Running') {
        throw 'The Windows Firewall service is not running.'
    }
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
    $record.firewall_profiles = @(Get-NetFirewallProfile | Select-Object Name, Enabled)
    foreach ($program in @($python, $git)) {
        $name = 'round28-' + $Event + '-' + [Guid]::NewGuid().ToString('N')
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound `
            -Program $program -Action Block -Profile Any -Enabled True | Out-Null
        $rules += $name
    }
    $record.outbound_rules = @($rules | ForEach-Object {
        $rule = Get-NetFirewallRule -Name $_
        $application = $rule | Get-NetFirewallApplicationFilter
        [ordered]@{ name = $rule.Name; enabled = [string]$rule.Enabled;
            direction = [string]$rule.Direction; action = [string]$rule.Action;
            program = $application.Program }
    })
    $sourceLocked = $true
    # Generic write includes SYNCHRONIZE, which read handles also need.
    # Deny specific mutation rights while retaining read/traverse/synchronize.
    & icacls.exe $source /deny "*${sid}:(OI)(CI)(WD,AD,WEA,WA,DE,DC)" /T /C /Q
    if ($LASTEXITCODE -ne 0) { throw 'Could not apply the source write-deny ACL.' }
    $record.source_acl = (Get-Acl -LiteralPath $source).Sddl
    $record.source_write_deny = $true
    $record.status = 'observing'
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'host-boundary.json') -Encoding utf8

    & $python -I -S -B $runner --repo $source --candidate $candidate run --event $Event --output $observation
    $exitCode = $LASTEXITCODE
    $record.observation_exit = $exitCode
    $record.status = if ($exitCode -eq 0) { 'observation-passed' } else { 'observation-failed' }
    if (Test-Path -LiteralPath (Join-Path $observation 'receipt.json')) {
        $record.receipt_sha256 = (Get-FileHash -LiteralPath (Join-Path $observation 'receipt.json') -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
catch {
    $record.status = 'setup-or-observation-error'
    $record.error = $_.Exception.Message
    Write-Host $_.Exception.Message
    $exitCode = 1
}
finally {
    # Restore only this ephemeral slot's ACL and firewall rules after execution.
    if ($sourceLocked) {
        & icacls.exe $source /remove:d "*$sid" /T /C /Q
        $record.acl_cleanup_exit = $LASTEXITCODE
        if ($LASTEXITCODE -ne 0) { $exitCode = 1 }
    }
    foreach ($name in $rules) {
        try { Remove-NetFirewallRule -Name $name -ErrorAction Stop }
        catch { $record.firewall_cleanup_error = $_.Exception.Message; $exitCode = 1 }
    }
    foreach ($profile in $firewallProfiles) {
        try { Set-NetFirewallProfile -Profile $profile.Name -Enabled $profile.Enabled -ErrorAction Stop }
        catch { $record.firewall_profile_cleanup_error = $_.Exception.Message; $exitCode = 1 }
    }
    $record.finished_at_utc = (Get-Date).ToUniversalTime().ToString('o')
    $record.controller_exit = $exitCode
    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $evidence 'host-boundary.json') -Encoding utf8
    Stop-Transcript | Out-Null
}
exit $exitCode
