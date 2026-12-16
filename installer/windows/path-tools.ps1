# Adds or removes a folder in the current user's PATH.
param([Parameter(Mandatory)][ValidateSet('Add','Remove')][string]$Action,
      [Parameter(Mandatory)][string]$Dir)
$current = [Environment]::GetEnvironmentVariable('Path', 'User')
$parts = @()
if ($current) { $parts = $current -split ';' | Where-Object { $_ -ne '' } }
$parts = $parts | Where-Object { $_.TrimEnd('\') -ine $Dir.TrimEnd('\') }
if ($Action -eq 'Add') { $parts += $Dir }
[Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')
