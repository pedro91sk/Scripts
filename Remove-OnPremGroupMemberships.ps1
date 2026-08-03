#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Creates a complete pre-change backup of matching direct AD group memberships
    and optionally removes those memberships in user-based batches.

.DESCRIPTION
    The script always performs discovery first for the complete input CSV and
    writes a unique run folder containing:
      - membership_backup.csv  : authoritative rollback snapshot
      - discovery_log.csv      : result for every input user
      - preview_actions.csv    : simulated action rows in preview mode
      - removal_actions.csv    : one row written immediately after every real action
      - manifest.json          : run metadata and SHA256 hash of the backup

    No removal occurs unless -ExecuteRemoval is supplied. Without that switch,
    the script simulates the same batching and action loop, reports each action
    as "Would remove", and writes preview_actions.csv.

    Users are processed in batches. The default batch
    size is 100 unique users. A user who belongs to multiple matching groups
    counts as one user, and all of that user's matching direct memberships are
    processed together before moving to the next user.

    After each completed batch, the operator is asked whether the next batch
    should be processed. No prompt is shown after the final batch.
#>

[CmdletBinding()]
param(
    [string]$InputCsv = "C:\Temp\user_input.csv",

    [string]$OutputRoot = "C:\Temp\LicensingGroupRemoval",

    [switch]$ExecuteRemoval,

    [ValidateRange(1, 10000)]
    [int]$BatchSize = 500
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Only direct security-group memberships whose group names contain one of
# these patterns are targeted.
$GroupNamePatterns = @("*Licen*", "*Lizen*")

Import-Module ActiveDirectory -ErrorAction Stop

function Write-CsvRecord {
    param(
        [Parameter(Mandatory)]
        [psobject]$Record,

        [Parameter(Mandatory)]
        [string]$Path
    )

    if (Test-Path -LiteralPath $Path) {
        $Record |
            Export-Csv `
                -LiteralPath $Path `
                -Append `
                -NoTypeInformation `
                -Encoding UTF8
    }
    else {
        $Record |
            Export-Csv `
                -LiteralPath $Path `
                -NoTypeInformation `
                -Encoding UTF8
    }
}

if (-not (Test-Path -LiteralPath $InputCsv -PathType Leaf)) {
    throw "Input CSV not found: $InputCsv"
}

$InputRows = @(Import-Csv -LiteralPath $InputCsv)

if ($InputRows.Count -eq 0) {
    throw "The input CSV is empty: $InputCsv"
}

if ($InputRows[0].PSObject.Properties.Name -notcontains "UserPrincipalName") {
    throw "The input CSV must contain a column named 'UserPrincipalName'."
}

$UserPrincipalNames = @(
    $InputRows |
        ForEach-Object {
            if ($null -ne $_.UserPrincipalName) {
                $_.UserPrincipalName.ToString().Trim()
            }
        } |
        Where-Object {
            -not [string]::IsNullOrWhiteSpace($_)
        } |
        Sort-Object -Unique
)

if ($UserPrincipalNames.Count -eq 0) {
    throw "The UserPrincipalName column contains no usable values."
}

$RunId = [guid]::NewGuid().ToString()
$RunStamp = Get-Date -Format "yyyyMMdd_HHmmss"
$RunDirectory = Join-Path `
    -Path $OutputRoot `
    -ChildPath "Run_${RunStamp}_$($RunId.Substring(0,8))"

New-Item `
    -Path $RunDirectory `
    -ItemType Directory `
    -Force |
    Out-Null

$BackupCsv = Join-Path $RunDirectory "membership_backup.csv"
$DiscoveryLogCsv = Join-Path $RunDirectory "discovery_log.csv"
$PreviewActionCsv = Join-Path $RunDirectory "preview_actions.csv"
$RemovalActionCsv = Join-Path $RunDirectory "removal_actions.csv"
$ManifestJson = Join-Path $RunDirectory "manifest.json"

$SnapshotRows = [System.Collections.Generic.List[object]]::new()
$DiscoveryRows = [System.Collections.Generic.List[object]]::new()
$PreflightFailed = $false

Write-Host ""
Write-Host "Run ID: $RunId" -ForegroundColor Cyan
Write-Host "Run directory: $RunDirectory" -ForegroundColor Cyan
Write-Host ""
Write-Host "Phase 1: Discovering and backing up memberships..." -ForegroundColor Cyan

foreach ($UserPrincipalName in $UserPrincipalNames) {
    Write-Host "Processing user: $UserPrincipalName"

    try {
        # Escape a single quote for the AD filter string.
        $EscapedUpn = $UserPrincipalName.Replace("'", "''")

        $FoundUsers = @(
            Get-ADUser `
                -Filter "UserPrincipalName -eq '$EscapedUpn'" `
                -Properties DisplayName,
                            UserPrincipalName,
                            ObjectGUID,
                            SID,
                            DistinguishedName `
                -ErrorAction Stop
        )

        if ($FoundUsers.Count -eq 0) {
            throw "User not found"
        }

        if ($FoundUsers.Count -gt 1) {
            throw "More than one AD user was returned for this UPN"
        }

        $User = $FoundUsers[0]

        $Groups = @(
            Get-ADPrincipalGroupMembership `
                -Identity $User `
                -ErrorAction Stop
        )

        $MatchingGroups = @(
            $Groups |
                Where-Object {
                    $_.GroupCategory -eq "Security" -and
                    (
                        $_.Name -like $GroupNamePatterns[0] -or
                        $_.Name -like $GroupNamePatterns[1]
                    )
                }
        )

        foreach ($Group in $MatchingGroups) {
            [void]$SnapshotRows.Add(
                [PSCustomObject]@{
                    RunId                 = $RunId
                    SnapshotTimestamp     = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                    UserPrincipalName      = $User.UserPrincipalName
                    UserDisplayName        = $User.DisplayName
                    UserObjectGuid         = $User.ObjectGUID.ToString()
                    UserSid                = $User.SID.Value
                    UserDistinguishedName  = $User.DistinguishedName
                    GroupName              = $Group.Name
                    GroupObjectGuid        = $Group.ObjectGUID.ToString()
                    GroupSid               = $Group.SID.Value
                    GroupDistinguishedName = $Group.DistinguishedName
                    GroupCategory          = $Group.GroupCategory
                    GroupScope             = $Group.GroupScope
                }
            )
        }

        [void]$DiscoveryRows.Add(
            [PSCustomObject]@{
                RunId               = $RunId
                Timestamp           = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                UserPrincipalName   = $UserPrincipalName
                MatchingGroupCount  = $MatchingGroups.Count
                Status              = if ($MatchingGroups.Count -gt 0) {
                    "Ready"
                }
                else {
                    "No matching group"
                }
                Message             = ""
            }
        )
    }
    catch {
        $PreflightFailed = $true

        [void]$DiscoveryRows.Add(
            [PSCustomObject]@{
                RunId               = $RunId
                Timestamp           = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                UserPrincipalName   = $UserPrincipalName
                MatchingGroupCount  = 0
                Status              = "Preflight failed"
                Message             = $_.Exception.Message
            }
        )

        Write-Warning ("{0}: {1}" -f $UserPrincipalName, $_.Exception.Message)
    }
}

$DiscoveryRows |
    Export-Csv `
        -LiteralPath $DiscoveryLogCsv `
        -NoTypeInformation `
        -Encoding UTF8

if ($SnapshotRows.Count -gt 0) {
    $SnapshotRows |
        Sort-Object UserPrincipalName, GroupName |
        Export-Csv `
            -LiteralPath $BackupCsv `
            -NoTypeInformation `
            -Encoding UTF8
}

if ($PreflightFailed) {
    Write-Host ""
    throw "Preflight failed for one or more users. No memberships were removed. Review: $DiscoveryLogCsv"
}

if ($SnapshotRows.Count -eq 0) {
    Write-Host ""
    Write-Host "No matching direct security-group memberships were found." -ForegroundColor Yellow
    Write-Host "No changes were made."
    Write-Host "Discovery log: $DiscoveryLogCsv"
    return
}

$UsersWithMatchingMemberships = @(
    $SnapshotRows |
        Select-Object -ExpandProperty UserObjectGuid -Unique
).Count

$BackupHash = (
    Get-FileHash `
        -LiteralPath $BackupCsv `
        -Algorithm SHA256
).Hash

$Manifest = [PSCustomObject]@{
    RunId                        = $RunId
    CreatedAt                    = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    ComputerName                 = $env:COMPUTERNAME
    ExecutedBy                   = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    InputCsv                     = (Resolve-Path -LiteralPath $InputCsv).Path
    BackupCsv                    = $BackupCsv
    BackupSha256                 = $BackupHash
    MembershipRowCount           = $SnapshotRows.Count
    InputUserCount               = $UserPrincipalNames.Count
    UsersWithMatchingMemberships = $UsersWithMatchingMemberships
    ExecuteRemoval               = [bool]$ExecuteRemoval
    ActionMode                   = if ($ExecuteRemoval) { "Removal" } else { "Preview simulation" }
    PreviewActionCsv             = if (-not $ExecuteRemoval) { $PreviewActionCsv } else { $null }
    RemovalActionCsv             = if ($ExecuteRemoval) { $RemovalActionCsv } else { $null }
    BatchSize                    = $BatchSize
    GroupNamePatterns            = $GroupNamePatterns
}

$Manifest |
    ConvertTo-Json -Depth 4 |
    Set-Content `
        -LiteralPath $ManifestJson `
        -Encoding UTF8

Write-Host ""
Write-Host "Backup created before any changes:" -ForegroundColor Green
Write-Host "  $BackupCsv"
Write-Host "Backup SHA256: $BackupHash"
Write-Host "Membership rows: $($SnapshotRows.Count)"
Write-Host "Users with matching memberships: $UsersWithMatchingMemberships"

$SimulationMode = -not $ExecuteRemoval
$ActionCsv = if ($SimulationMode) {
    $PreviewActionCsv
}
else {
    $RemovalActionCsv
}

Write-Host ""

if ($SimulationMode) {
    Write-Host "PREVIEW MODE: No memberships will be removed." -ForegroundColor Yellow
    Write-Host "The script will run the same user batching and membership checks."
    Write-Host "Planned actions will be written to:"
    Write-Host "  $PreviewActionCsv"
    Write-Host ""
    Write-Host "Phase 2: Simulating membership removals..." -ForegroundColor Cyan
}
else {
    Write-Host "EXECUTION MODE: Memberships will be removed." -ForegroundColor Red
    Write-Host ""
    Write-Host "Phase 2: Removing memberships..." -ForegroundColor Cyan
}

# Group the backup rows by user GUID.
# This makes the batch size apply to unique users rather than membership rows.
$UsersToProcess = @(
    $SnapshotRows |
        Group-Object -Property UserObjectGuid |
        Sort-Object {
            $_.Group[0].UserPrincipalName
        }
)

$TotalUsersToProcess = $UsersToProcess.Count
$ProcessedUserCount = 0
$BatchNumber = 0
$StoppedByOperator = $false

Write-Host "Users with matching memberships: $TotalUsersToProcess"
Write-Host "Batch size: $BatchSize users"
Write-Host ""

for (
    $BatchStart = 0
    $BatchStart -lt $TotalUsersToProcess
    $BatchStart += $BatchSize
) {
    $BatchNumber++

    $BatchEnd = [Math]::Min(
        $BatchStart + $BatchSize - 1,
        $TotalUsersToProcess - 1
    )

    $CurrentBatch = @(
        $UsersToProcess[$BatchStart..$BatchEnd]
    )

    Write-Host "============================================================"

    if ($SimulationMode) {
        Write-Host "Preview batch $BatchNumber" -ForegroundColor Cyan
    }
    else {
        Write-Host "Removal batch $BatchNumber" -ForegroundColor Cyan
    }

    Write-Host "Users $($BatchStart + 1) through $($BatchEnd + 1)"
    Write-Host "============================================================"

    foreach ($UserGroup in $CurrentBatch) {
        # Process all matching direct memberships belonging to this user.
        $UserSnapshotRows = @(
            $UserGroup.Group |
                Sort-Object GroupName
        )

        foreach ($SnapshotRow in $UserSnapshotRows) {
            $Status = "Failed"
            $Message = ""

            try {
                # Re-read the objects so preview and execution mode both verify
                # the current membership state at action time.
                $User = Get-ADUser `
                    -Identity ([guid]$SnapshotRow.UserObjectGuid) `
                    -Properties MemberOf `
                    -ErrorAction Stop

                $Group = Get-ADGroup `
                    -Identity ([guid]$SnapshotRow.GroupObjectGuid) `
                    -ErrorAction Stop

                if ($User.MemberOf -notcontains $Group.DistinguishedName) {
                    $Status = "Already absent"
                    $Message = "The direct membership is no longer present."
                }
                elseif ($SimulationMode) {
                    $Status = "Would remove"
                    $Message = "Preview only. No change was made."
                }
                else {
                    Remove-ADGroupMember `
                        -Identity $Group `
                        -Members $User `
                        -Confirm:$false `
                        -ErrorAction Stop

                    # Verify that the direct membership is gone.
                    # AD replication or an immediate stale read can temporarily
                    # make the membership appear to still exist, so retry before
                    # classifying the result.
                    $RemovalVerified = $false
                    $VerificationAttempts = 5
                    $VerificationDelaySeconds = 3

                    for ($Attempt = 1; $Attempt -le $VerificationAttempts; $Attempt++) {
                        $UserAfter = Get-ADUser `
                            -Identity $User.ObjectGUID `
                            -Properties MemberOf `
                            -ErrorAction Stop

                        if ($UserAfter.MemberOf -notcontains $Group.DistinguishedName) {
                            $RemovalVerified = $true
                            break
                        }

                        if ($Attempt -lt $VerificationAttempts) {
                            Start-Sleep -Seconds $VerificationDelaySeconds
                        }
                    }

                    if ($RemovalVerified) {
                        $Status = "Removed"
                        $Message = "Direct group membership removed and verified."
                    }
                    else {
                        $Status = "Verification pending"
                        $Message = "Remove-ADGroupMember completed without an error, but the membership was still visible after $VerificationAttempts verification attempts. Verify again after AD replication."
                    }
                }
            }
            catch {
                $Status = "Failed"
                $Message = $_.Exception.Message
            }

            # Write every result immediately so an interruption does not lose
            # the results of earlier simulated or real actions.
            Write-CsvRecord `
                -Path $ActionCsv `
                -Record (
                    [PSCustomObject]@{
                        RunId               = $RunId
                        Timestamp           = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                        Mode                = if ($SimulationMode) { "Preview" } else { "Removal" }
                        BatchNumber         = $BatchNumber
                        UserPrincipalName   = $SnapshotRow.UserPrincipalName
                        UserObjectGuid      = $SnapshotRow.UserObjectGuid
                        GroupName           = $SnapshotRow.GroupName
                        GroupObjectGuid     = $SnapshotRow.GroupObjectGuid
                        Status              = $Status
                        Message             = $Message
                    }
                )

            $Colour = switch ($Status) {
                "Removed"             { "Green" }
                "Would remove"        { "Cyan" }
                "Already absent"      { "Yellow" }
                "Verification pending" { "Yellow" }
                default               { "Red" }
            }

            Write-Host `
                "$($SnapshotRow.UserPrincipalName) -> $($SnapshotRow.GroupName): $Status" `
                -ForegroundColor $Colour
        }

        # Count the user only after all matching groups for that user have been
        # checked or processed.
        $ProcessedUserCount++
    }

    Write-Host ""

    if ($SimulationMode) {
        Write-Host "Preview batch $BatchNumber completed." -ForegroundColor Green
    }
    else {
        Write-Host "Removal batch $BatchNumber completed." -ForegroundColor Green
    }

    Write-Host "Processed users: $ProcessedUserCount of $TotalUsersToProcess"

    # Do not prompt after the final batch.
    if ($ProcessedUserCount -lt $TotalUsersToProcess) {
        if ($SimulationMode) {
            $Prompt = "Preview the next batch of up to $BatchSize users? [Y/N]"
        }
        else {
            $Prompt = "Remove memberships for the next batch of up to $BatchSize users? [Y/N]"
        }

        do {
            $Answer = (Read-Host $Prompt).Trim()
        }
        until ($Answer -match '^(y|yes|n|no)$')

        if ($Answer -notmatch '^(y|yes)$') {
            $StoppedByOperator = $true

            Write-Host ""

            if ($SimulationMode) {
                Write-Host "Preview simulation stopped by the operator." -ForegroundColor Yellow
            }
            else {
                Write-Host "Removal stopped by the operator." -ForegroundColor Yellow
            }

            Write-Host "No further users will be processed."
            break
        }

        Write-Host ""
    }
}

Write-Host ""
Write-Host "============================================================"

if ($StoppedByOperator) {
    if ($SimulationMode) {
        Write-Host "Preview stopped after $ProcessedUserCount users" -ForegroundColor Yellow
    }
    else {
        Write-Host "Removal stopped after $ProcessedUserCount users" -ForegroundColor Yellow
    }
}
else {
    if ($SimulationMode) {
        Write-Host "All preview batches completed" -ForegroundColor Green
    }
    else {
        Write-Host "All removal batches completed" -ForegroundColor Green
    }
}

Write-Host "============================================================"
Write-Host "Mode:             $(if ($SimulationMode) { 'Preview simulation' } else { 'Removal' })"
Write-Host "Processed users:  $ProcessedUserCount of $TotalUsersToProcess"
Write-Host "Backup:           $BackupCsv"
Write-Host "Action log:       $ActionCsv"
Write-Host "Manifest:         $ManifestJson"
Write-Host ""

if ($SimulationMode) {
    Write-Host "No Active Directory memberships were changed." -ForegroundColor Yellow
    Write-Host "Run again with -ExecuteRemoval when the preview has been approved."
    Write-Host ""
}
