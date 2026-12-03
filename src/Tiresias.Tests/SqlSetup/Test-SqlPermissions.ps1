# Requires SQL Server Express LocalDB and sqlcmd on PATH. Each fixture uses a fresh private instance.
# The upgrade leg adopts per-database installs of schema versions 1 and 2 from their release tags
# (CI fetches the app-v* tags first) and of version 3 from legacy-v3-setup.sql, which no release shipped.
param([string] $V1Release = 'app-v0.6.0', [string] $V2Release = 'app-v0.7.1')
$ErrorActionPreference = 'Stop'
$localDb = (Get-Command SqlLocalDB.exe).Source
$sqlcmd = (Get-Command sqlcmd.exe).Source
$sqlDirectory = Join-Path $PSScriptRoot '../../Tiresias.Broker/sql'
$password = [guid]::NewGuid().ToString('N') + 'Ax9!'
$currentVersion = [regex]::Match((Get-Content -Raw (Join-Path $sqlDirectory '01-tiresias-broker.sql')), 'SET @BrokerVersion = (\d+);').Groups[1].Value
if (-not $currentVersion) { throw '01-tiresias-broker.sql stamps no schema version.' }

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

$variables = @('Database=AppDb', 'BrokerDatabase=Tiresias', "ProvisionerPassword=$password", "SigningCertPassword=$password", "CurrentVersion=$currentVersion")

Invoke-WithLocalDb {
    param($server)
    & $sqlcmd -S $server -E -C -b -l 30 -i (Join-Path $PSScriptRoot 'permissions.sql') -v @variables
    if ($LASTEXITCODE -ne 0) { throw 'SQL setup regression failed.' }

    $session = [System.Data.SqlClient.SqlConnection]::new("Server=$server;Database=AppDb;User ID=tir_22334455_1_read;Password=$password;Pooling=false")
    try {
        $session.Open()
        $cleanup = "EXECUTE AS LOGIN = 'tiresias_provisioner'; EXEC tir.EndLease '22334455'; REVERT;
            IF SUSER_ID('tir_22334455_1_read') IS NOT NULL THROW 50106, 'An active lease login survived cleanup.', 1;
            IF NOT EXISTS (SELECT 1 FROM tir.Lease WHERE LoginName = 'tir_22334455_1_read' AND EndReason = 'ended' AND SessionsKilled = 1)
                THROW 50116, 'The lease log must count the session the lease end killed.', 1;"
        & $sqlcmd -S $server -E -C -b -d Tiresias -Q $cleanup
        if ($LASTEXITCODE -ne 0) { throw 'The provisioner could not retire an in-use login.' }
    } finally { $session.Dispose() }
}

# The SqlException number the broker's gateway gets when it calls tir.SchemaVersion in $Database the
# way it does (an RPC with named parameters) in shape 4, 3 or 2; 0 when the call succeeds.
function Get-ProbeError([string] $server, [string] $database, [int] $shape) {
    $connection = [System.Data.SqlClient.SqlConnection]::new("Server=$server;Database=$database;Integrated Security=true;Pooling=false")
    try {
        $connection.Open()
        $command = [System.Data.SqlClient.SqlCommand]::new('tir.SchemaVersion', $connection)
        $command.CommandType = [System.Data.CommandType]::StoredProcedure
        function Add-Output($name, $type, $size = 0) {
            $p = if ($size) { $command.Parameters.Add($name, $type, $size) } else { $command.Parameters.Add($name, $type) }
            $p.Direction = [System.Data.ParameterDirection]::Output
        }
        Add-Output '@Version' ([System.Data.SqlDbType]::Int)
        if ($shape -ge 3) { Add-Output '@Signatures' ([System.Data.SqlDbType]::VarChar) 16 }
        if ($shape -ge 4) {
            $command.Parameters.Add('@Database', [System.Data.SqlDbType]::NVarChar, 128).Value = 'TenantB'
            Add-Output '@Mode' ([System.Data.SqlDbType]::VarChar) 16
            Add-Output '@BrokerVersion' ([System.Data.SqlDbType]::Int)
            Add-Output '@Target' ([System.Data.SqlDbType]::VarChar) 16
            Add-Output '@TargetVersion' ([System.Data.SqlDbType]::Int)
            Add-Output '@TargetSignature' ([System.Data.SqlDbType]::VarChar) 16
            Add-Output '@TidyBlocked' ([System.Data.SqlDbType]::Bit)
        }
        try { [void] $command.ExecuteNonQuery(); return 0 } catch [System.Data.SqlClient.SqlException] { return $_.Exception.Number }
    } finally { $connection.Dispose() }
}

Invoke-WithLocalDb {
    param($server, $directory)
    & $sqlcmd -S $server -E -C -b -l 30 -i (Join-Path $PSScriptRoot 'server.sql') -v @variables
    if ($LASTEXITCODE -ne 0) { throw 'SQL server-mode regression failed.' }

    # The probe chain (SqlServerGateway.ProbeAsync): v4, then v3 on 8144/8145, then v2 on 8144, v1 on 2812.
    $v4OnBroker = Get-ProbeError $server 'Tiresias' 4
    $v4OnV3 = Get-ProbeError $server 'OldV3' 4
    $v3OnV3 = Get-ProbeError $server 'OldV3' 3
    $v4OnV2 = Get-ProbeError $server 'OldV2' 4
    $v3OnV2 = Get-ProbeError $server 'OldV2' 3
    $v2OnV2 = Get-ProbeError $server 'OldV2' 2
    $v4OnV1 = Get-ProbeError $server 'OldV1' 4
    if ($v4OnBroker -ne 0) { throw "The broker database must take the version 4 call (got $v4OnBroker)." }
    if ($v4OnV3 -notin 8144, 8145 -or $v3OnV3 -ne 0) { throw "A version 3 install must refuse the version 4 call with 8144 or 8145 (got $v4OnV3) and take the version 3 call (got $v3OnV3)." }
    if ($v4OnV2 -notin 8144, 8145 -or $v3OnV2 -ne 8144 -or $v2OnV2 -ne 0) { throw "A version 2 install must refuse version 4 with 8144/8145 (got $v4OnV2), version 3 with 8144 (got $v3OnV2), and take version 2 (got $v2OnV2)." }
    if ($v4OnV1 -ne 2812) { throw "A database without tir.SchemaVersion must answer 2812 (got $v4OnV1)." }

    # A tenant session holding a lock on a lease user: the tidy gets 1222 there (5 s lock timeout),
    # leaves it unblocked, and still tidies TenantB.
    $lease = "EXECUTE AS LOGIN = 'tiresias_provisioner';
        DECLARE @L sysname, @P nvarchar(128), @E datetime2 = DATEADD(hour, 1, SYSUTCDATETIME());
        EXEC tir.BeginLease 'abcd1234', 'read', @E, @L OUTPUT, @P OUTPUT, N'Ten''ant]A';
        EXEC tir.BeginLease 'abcd1234', 'read', @E, @L OUTPUT, @P OUTPUT, N'TenantB';
        EXEC tir.EndLease 'abcd1234';
        REVERT;"
    & $sqlcmd -S $server -E -C -b -d Tiresias -Q $lease
    if ($LASTEXITCODE -ne 0) { throw 'Could not set up the held-lock tidy case.' }
    $holder = [System.Data.SqlClient.SqlConnection]::new("Server=$server;Database=Ten'ant]A;Integrated Security=true;Pooling=false")
    try {
        $holder.Open()
        $transaction = $holder.BeginTransaction()
        $lock = $holder.CreateCommand()
        $lock.Transaction = $transaction
        $lock.CommandText = "DECLARE @Sql nvarchar(400) = (SELECT N'ALTER USER ' + QUOTENAME(name) + N' WITH DEFAULT_SCHEMA = dbo;'
            FROM sys.database_principals WHERE name LIKE N'tir[_]abcd1234[_]%'); EXEC (@Sql);"
        [void] $lock.ExecuteNonQuery()
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        & $sqlcmd -S $server -E -C -b -d Tiresias -Q "EXECUTE AS LOGIN = N'tiresias_cleanup' WITH NO REVERT; EXEC tir.TidyUsers;"
        if ($LASTEXITCODE -ne 0) { throw 'The tidy must catch a held lock, not fail.' }
        if ($timer.Elapsed.TotalSeconds -gt 60) { throw "The tidy waited $($timer.Elapsed) on a held lock." }
        if ($timer.Elapsed.TotalSeconds -lt 4) { throw "The tidy took $($timer.Elapsed): the lock was never in its way." }
        $transaction.Rollback()
    } finally { $holder.Dispose() }
    $check = "IF NOT EXISTS (SELECT 1 FROM [Ten'ant]]A].sys.database_principals WHERE name LIKE N'tir[_]abcd1234[_]%')
            THROW 50380, 'The tidy must leave a user it could not lock.', 1;
        IF EXISTS (SELECT 1 FROM TenantB.sys.database_principals WHERE name LIKE N'tir[_]abcd1234[_]%')
            THROW 50381, 'A lock in one tenant must not stop the tidy of the next.', 1;
        IF EXISTS (SELECT 1 FROM tir.[Database] WHERE UnenrolledAt IS NULL AND ((TidyStartedAt IS NOT NULL AND TidyDoneAt IS NULL) OR TidySkippedAt IS NOT NULL))
            THROW 50382, 'A held lock (1222) is transient: no database may be left tidy-blocked.', 1;"
    & $sqlcmd -S $server -E -C -b -d Tiresias -Q $check
    if ($LASTEXITCODE -ne 0) { throw 'The tidy under a held lock misbehaved.' }

    # The broker database's trust rules, one case each, through the block the app runs read-only.
    $broker = Get-Content -Raw '01-tiresias-broker.sql'
    $begin = $broker.IndexOf('-- trust-check begin')
    $end = $broker.IndexOf('-- trust-check end')
    if ($begin -lt 0 -or $end -lt $begin) { throw '01-tiresias-broker.sql has no trust-check block.' }
    Set-Content -Path (Join-Path $directory 'trust-check.sql') -Value $broker.Substring($begin, $end - $begin)
    Copy-Item '01-tiresias-broker.sql' $directory
    Push-Location $directory
    try { & $sqlcmd -S $server -E -C -b -l 30 -i (Join-Path $PSScriptRoot 'trust.sql') -v @variables } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw 'SQL broker trust regression failed.' }
    # Run by hand on an untrusted broker database, 01 stops before changing anything, with 50015.
    & $sqlcmd -S $server -E -C -b -d Tiresias -Q 'CREATE USER alice WITHOUT LOGIN; ALTER ROLE db_datawriter ADD MEMBER alice;'
    if ($LASTEXITCODE -ne 0) { throw 'Could not make the broker database untrusted.' }
    $output = & $sqlcmd -S $server -E -C -b -l 30 -i '01-tiresias-broker.sql' -v @variables 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0 -or $output -notmatch 'Msg 50015' -or $output -notmatch 'db_datawriter') {
        throw "01-tiresias-broker.sql must THROW 50015 naming the breach on an untrusted broker database:`n$output"
    }
    & $sqlcmd -S $server -E -C -b -d Tiresias -Q 'ALTER ROLE db_datawriter DROP MEMBER alice; DROP USER alice;'
    & $sqlcmd -S $server -E -C -b -l 30 -i '01-tiresias-broker.sql' -v @variables
    if ($LASTEXITCODE -ne 0) { throw '01-tiresias-broker.sql must run again once the breach is gone.' }
    Write-Host 'Server mode: states, leases, signatures, hostile tenant, cleanup, the probe chain and broker trust hold.'
}

Invoke-WithLocalDb {
    param($server, $directory)
    # upgrade.sql reads the scripts by relative path (sqlcmd's :r takes no variables).
    foreach ($legacy in @(@{ Tag = $V1Release; File = 'legacy-v1.sql' }, @{ Tag = $V2Release; File = 'legacy-v2.sql' })) {
        $script = git show "$($legacy.Tag):src/Tiresias.Broker/sql/01-tiresias-setup.sql"
        if ($LASTEXITCODE -ne 0) { throw "Could not read the setup script of $($legacy.Tag); fetch the tags first." }
        Set-Content -Path (Join-Path $directory $legacy.File) -Value $script
    }
    Copy-Item '01-tiresias-broker.sql', (Join-Path $PSScriptRoot 'legacy-v3-setup.sql'), (Join-Path $PSScriptRoot 'expect-adopted.sql') $directory
    $upgrade = Join-Path $PSScriptRoot 'upgrade.sql'
    $upgradeVariables = $variables | Where-Object { $_ -notlike 'Database=*' }
    Push-Location $directory
    try { & $sqlcmd -S $server -E -C -b -l 30 -i $upgrade -v @upgradeVariables } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw 'Adopting the per-database SQL setups failed.' }
    Write-Host "Adopted per-database setups of versions 1 ($V1Release), 2 ($V2Release) and 3 into a broker database at version $currentVersion."
}
