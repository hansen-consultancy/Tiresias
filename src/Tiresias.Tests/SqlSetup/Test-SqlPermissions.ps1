# Requires SQL Server Express LocalDB and sqlcmd on PATH. Each fixture uses a fresh private instance.
# -PreviousRelease names the release tag whose setup script the upgrade starts from; by default the
# newest app-v* tag (CI fetches the tags first).
param([string] $PreviousRelease)
$ErrorActionPreference = 'Stop'
$localDb = (Get-Command SqlLocalDB.exe).Source
$sqlcmd = (Get-Command sqlcmd.exe).Source
$sqlDirectory = Join-Path $PSScriptRoot '../../Tiresias.Broker/sql'
$password = [guid]::NewGuid().ToString('N') + 'Ax9!'
$currentVersion = [regex]::Match((Get-Content -Raw (Join-Path $sqlDirectory '01-tiresias-setup.sql')), 'SET @Version = (\d+);').Groups[1].Value
if (-not $currentVersion) { throw '01-tiresias-setup.sql stamps no schema version.' }

# Runs $Body with a disposable LocalDB instance and a temporary folder for its database files.
function Invoke-WithLocalDb([scriptblock] $Body) {
    $instance = 'TiresiasTest-' + [guid]::NewGuid().ToString('N')
    $directory = [System.IO.Directory]::CreateTempSubdirectory('tiresias-sql-')
    $previousDirectory = $env:TiresiasSqlTestDirectory
    try {
        $env:TiresiasSqlTestDirectory = $directory.FullName.Replace("'", "''")
        & $localDb create $instance
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the disposable LocalDB instance.' }
        try {
            & $localDb start $instance
            if ($LASTEXITCODE -ne 0) { throw 'Could not start the disposable LocalDB instance.' }
            Push-Location $sqlDirectory
            try { & $Body "(localdb)\$instance" $directory.FullName } finally { Pop-Location }
        } finally {
            & $localDb stop $instance -k
            & $localDb delete $instance
            if ($LASTEXITCODE -ne 0) { throw "Could not remove disposable LocalDB instance $instance." }
        }
    } finally {
        $env:TiresiasSqlTestDirectory = $previousDirectory
        Get-ChildItem $directory.FullName | Remove-Item
        $directory.Delete()
    }
}

$variables = @('Database=AppDb', "ProvisionerPassword=$password", "SigningCertPassword=$password", "CurrentVersion=$currentVersion")

Invoke-WithLocalDb {
    param($server)
    & $sqlcmd -S $server -E -C -b -l 30 -i (Join-Path $PSScriptRoot 'permissions.sql') -v @variables
    if ($LASTEXITCODE -ne 0) { throw 'SQL setup regression failed.' }

    $session = [System.Data.SqlClient.SqlConnection]::new("Server=$server;Database=AppDb;User ID=tir_22334455_read;Password=$password;Pooling=false")
    try {
        $session.Open()
        $cleanup = "EXECUTE AS LOGIN = 'tiresias_provisioner'; EXEC tir.EndLease '22334455'; REVERT;
            IF SUSER_ID('tir_22334455_read') IS NOT NULL THROW 50106, 'An active lease login survived cleanup.', 1;
            IF NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_22334455_read' AND EndReason = 'ended' AND SessionsKilled = 1)
                THROW 50116, 'The lease log must count the session the lease end killed.', 1;"
        & $sqlcmd -S $server -E -C -b -d AppDb -Q $cleanup
        if ($LASTEXITCODE -ne 0) { throw 'The provisioner could not retire an in-use login.' }
    } finally { $session.Dispose() }
}

if (-not $PreviousRelease) {
    $PreviousRelease = git tag --list 'app-v*' --sort=-v:refname | Select-Object -First 1
    if (-not $PreviousRelease) { throw 'No app-v* release tag to upgrade from; fetch the tags first.' }
}
Invoke-WithLocalDb {
    param($server, $directory)
    # upgrade.sql reads both scripts by relative path (sqlcmd's :r takes no variables).
    $script = git show "${PreviousRelease}:src/Tiresias.Broker/sql/01-tiresias-setup.sql"
    if ($LASTEXITCODE -ne 0) { throw "Could not read the setup script of $PreviousRelease." }
    Set-Content -Path (Join-Path $directory 'previous-setup.sql') -Value $script
    Copy-Item '01-tiresias-setup.sql' $directory
    $upgrade = Join-Path $PSScriptRoot 'upgrade.sql'
    Push-Location $directory
    try { & $sqlcmd -S $server -E -C -b -l 30 -i $upgrade -v @variables } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "Upgrading the SQL setup from $PreviousRelease failed." }
    Write-Host "Upgraded the SQL setup from $PreviousRelease to schema version $currentVersion."
}
