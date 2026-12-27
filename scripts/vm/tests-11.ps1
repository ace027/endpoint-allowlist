# Runs inside the virtual machine, for tests-11.sh.
param([switch]$Prepare)
$ErrorActionPreference = 'Stop'
$files = 'C:\lab\files'

if ($Prepare) {
    # Off, as setup of the kit asks for, and as anybody has to who tries the driver.
    reg.exe add HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy /v VerifiedAndReputablePolicyState /t REG_DWORD /d 0 /f
    bcdedit.exe /set testsigning on
    $certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$files\test.cer"
    foreach ($name in 'Root', 'TrustedPublisher') {
        # The second one is missing on a new Windows, and this makes it.
        $store = New-Object Security.Cryptography.X509Certificates.X509Store $name, 'LocalMachine'
        $store.Open('ReadWrite')
        $store.Add($certificate)
        $store.Close()
    }
    exit 0
}

$failed = @()
try {
    Start-Transcript C:\lab\tests.log | Out-Null
    $bin = "$files\pgsql\bin"
    # Programs that complain are no reason to stop. Their exit codes are.
    $ErrorActionPreference = 'Continue'
    & "$bin\initdb.exe" -D "$files\db" -U postgres -E UTF8 --locale=C --auth=trust | Out-Null
    if ($LASTEXITCODE) { throw 'no database was made' }
    # PostgreSQL keeps whatever its output goes to, so waiting for that would not end.
    $start = Start-Process "$bin\pg_ctl.exe" "start -w -D $files\db -l $files\postgres.log -o `"-h 127.0.0.1`"" -WindowStyle Hidden -PassThru
    $start.WaitForExit()
    $env:DATABASE_URL = 'postgres://postgres@127.0.0.1:5432/postgres'
    $env:ALLOWLIST_THROWAWAY_COMPUTER = 'yes'
    $env:ALLOWLIST_SIGNED_DRIVER = "$files\allowlist.sys"
    $env:RUST_BACKTRACE = '1'
    foreach ($test in Get-ChildItem "$files\test-*.exe") {
        "--- $($test.BaseName)"
        cmd.exe /c "$($test.FullName) --ignored --nocapture 2>&1" | Out-Host
        if ($LASTEXITCODE) { $failed += $test.BaseName }
    }
    if ($failed) {
        Get-Content "$env:ProgramFiles\EndpointAllowlist\data\agent.log" -ErrorAction SilentlyContinue | Out-Host
    }
} catch {
    "$_"
    $failed += 'the preparation'
} finally {
    Stop-Transcript | Out-Null
    $result = if ($failed) { "failed: $failed" } else { 'all passed' }
    Set-Content C:\lab\ended.txt $result
}
