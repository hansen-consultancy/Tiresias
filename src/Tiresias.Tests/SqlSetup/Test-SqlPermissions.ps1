# Requires SQL Server Express LocalDB and sqlcmd on PATH. Uses a fresh private instance.
$ErrorActionPreference = 'Stop'
$localDb = (Get-Command SqlLocalDB.exe).Source
$sqlcmd = (Get-Command sqlcmd.exe).Source
$instance = 'TiresiasTest-' + [guid]::NewGuid().ToString('N')
$directory = [System.IO.Directory]::CreateTempSubdirectory('tiresias-sql-')
$password = [guid]::NewGuid().ToString('N') + 'Ax9!'
$previousDirectory = $env:TiresiasSqlTestDirectory
try {
    $env:TiresiasSqlTestDirectory = $directory.FullName.Replace("'", "''")
    & $localDb create $instance
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the disposable LocalDB instance.' }
    try {
        & $localDb start $instance
        if ($LASTEXITCODE -ne 0) { throw 'Could not start the disposable LocalDB instance.' }
        Push-Location (Join-Path $PSScriptRoot '../../Tiresias.Broker/sql')
        try {
            $variables = @('Database=AppDb', "ProvisionerPassword=$password", "SigningCertPassword=$password")
            & $sqlcmd -S "(localdb)\$instance" -E -C -b -l 30 -i (Join-Path $PSScriptRoot 'permissions.sql') -v @variables
            if ($LASTEXITCODE -ne 0) { throw 'SQL setup regression failed.' }

            $session = [System.Data.SqlClient.SqlConnection]::new("Server=(localdb)\$instance;Database=AppDb;User ID=tir_22334455_read;Password=$password;Pooling=false")
            try {
                $session.Open()
                $cleanup = "EXECUTE AS LOGIN = 'tiresias_provisioner'; EXEC tir.EndLease '22334455'; REVERT;
                    IF SUSER_ID('tir_22334455_read') IS NOT NULL THROW 50106, 'An active lease login survived cleanup.', 1;"
                & $sqlcmd -S "(localdb)\$instance" -E -C -b -d AppDb -Q $cleanup
                if ($LASTEXITCODE -ne 0) { throw 'The provisioner could not retire an in-use login.' }
            } finally { $session.Dispose() }
        } finally { Pop-Location }
    } finally {
        & $localDb stop $instance -k
        & $localDb delete $instance
        if ($LASTEXITCODE -ne 0) { throw "Could not remove disposable LocalDB instance $instance." }
    }
} finally {
    $env:TiresiasSqlTestDirectory = $previousDirectory
    foreach ($name in 'app.mdf', 'app.ldf') {
        [System.IO.File]::Delete((Join-Path $directory.FullName $name))
    }
    $directory.Delete()
}
