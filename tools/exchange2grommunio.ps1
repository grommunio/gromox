<#
# A PowerShell script for Exchange to grommunio migration.
#
# Copyright 2022-2026 Walter Hofstaedtler & grommunio GmbH
# SPDX-License-Identifier: AGPL-3.0-or-later
# Authors: grommunio <dev@grommunio.com>
#          Walter Hofstaedtler <walter@hofstaedtler.com>
#>
<# Notice:
#
# This script assumes a correct setup with grommunio attached to the LDAP/AD.
# Script is compatible beginning with Windows Server 2012R2 and PowerShell 2.0.
#>
<# Instructions:
#
# 1. The mailboxes that will be migrated should already exist on the grommunio
#    side or should be automatically created by the parameter $CreateGrommunioMailbox.
#
# 2. Plink.exe must be located in the same directory as the script (latest
#    version available at
#    https://the.earth.li/~sgtatham/putty/latest/w64/plink.exe).
#
# 2.1 Additionally you can use pageant.exe to make use of pubkey based ssh
#    authentication. The latest download is available at
#    https://the.earth.li/~sgtatham/putty/latest/w64/pageant.exe
#
# 3. The shared folder must be available from Windows and Linux (mount.cifs)
#    and have enough space for all .pst files. To conserve disk space, delete
#    the .pst file after each import by setting $DeletePST = $true.
#    Then only the mailboxes in work need space, see $Threads, and the
#    mailboxes that could not be imported. Their .pst files are kept.
#
# 4. Test the SSH login for plink.exe that it accepts the host key.
#
# 5. Set the variables - how should the migration proceed
#    Here you have to decide if the mailboxes should be created by the script and when the mailboxes should be created.
#
#    If the mailboxes are already created:
#      $CreateGrommunioMailbox = $false
#      $OnlyCreateGrommunioMailbox = $false
#    In this case, the script migrates the Exchange data into existing mailboxes, $Threads mailboxes at a time.
#
#    The mailboxes should be created during the migration process:
#      $CreateGrommunioMailbox = $true
#      $OnlyCreateGrommunioMailbox = $false
#    In this case, the script creates the mailbox and migrates the Exchange data,
#    then creates the next mailbox and migrates the Exchange data, and so on.
#
#    If the mailboxes should be created by the script before the actual migration.
#    This is a 2 pass migration, first all mailboxes are created and in the 2nd pass the Exchange data is migrated:
#      $CreateGrommunioMailbox = $true
#      $OnlyCreateGrommunioMailbox = $true
#    This is especially useful for large migrations, the mailboxes are created in advance,
#    the users may work with Grommunio immediately but still have empty mailboxes,
#    new mails arrive in the mailboxes and the old mails are migrated one by one.
#    For the 2nd pass set the variables like this:
#      $CreateGrommunioMailbox = $false
#      $OnlyCreateGrommunioMailbox = $false
#
#    When the migration is running unattended:
#      $StopOnError = $false
#    Otherwise the script waits for a command from the Administrator in case of an error and that
#    the whole night long. Thereby valuable migration time is destroyed.
#
#    The other settings are explained in the variables.
#
# 6. Launch the script from an (elevated) Exchange Admin shell.
#
#       Optional: Manually launch the Exchange Admin Shell for advanced functionality.
#       The Exchange 2010 Management Shell reports an old PowerShell 2.0.
#       Unfortunately, PowerShell 2.0 is missing some important commands
#       which this script needs for advanced functionality.
#       If you are migrating from Exchange 2010 and want to record the output of the
#       Linux commands in the log, you need to start the PowerShell session with this command:
#       C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -version 3.0 -noexit -command ". 'C:\Program Files\Microsoft\Exchange Server\V14\bin\RemoteExchange.ps1'; Connect-ExchangeServer -auto"
#
#       For newer versions of Exchange, you can launch the script in this way:
#       1. Right-click the Exchange Management Shell on the desktop and select 'Run as administrator'.
#       2. Wait for PowerShell to connect to the Exchange server.
#       3. Change directory to the folder where the script is stored, e.g. 'cd -d c:\grommunio'
#       4. The 'Mark of the Web' (MotW) flag is usually set when the script is downloaded.
#          This flag can be removed in File Explorer by right-clicking and selecting 'Properties' > 'Allow',
#          or in PowerShell using the command: 'Unblock-File .exchange2grommunio.ps1'.
#          Running a PowerShell script with the MotW flag set results in an error message.
#       5. Launch the script with execution policy bypass: '.\exchange2grommunio.ps1 -ExecutionPolicy bypass'.
#       6. If the above command does not work, set the Execution Policy to Bypass using the
#          command 'Set-ExecutionPolicy Bypass', and then launch the script as '.\exchange2grommunio.ps1'.
#
# 7. Test the migration.
#
# You may see this error:
#
#       New-MailboxExportRequest : The term 'New-MailboxExportRequest' is not
#       recognized as the name of a cmdlet, function, script file, or operable
#       program.
#
# Resolution:
#
# * Add the Administrator to the -Role "Mailbox Import Export"
# * New-ManagementRoleAssignment -Role "Mailbox Import Export" -User "Administrator" | ft -AutoSize
# * After migration, you can reset the membership
# * Remove-RoleGroupMember "Exchange Mailbox Import Export" -Member Administrator
#
#
# To mount the Windows share on Linux:
#
# 1. Create the Windows share $WinSharedFolder and give the $WindowsUser user at
#    least read rights to this folder. As the Exchange service runs as the Network
#    Service, give the Everyone group full rights to this folder!
#
# 2. Install the cifs-utils package
#    SUSE: `zypper in -y cifs-utils`
#    Debian / Ubuntu: `apt install cifs-utils`
#    EL: `yum install cifs-utils`
#
# 3. Create the mount point <shared folder name> in /mnt.
#    mkdir /mnt/<shared folder name>
#
# 4. Mount the Windows share. This needs the Windows user and password.
#    # mount.cifs "//<SERVER FQDN>/<shared folder name>" /mnt/<shared folder name> \
#        -v -o ro,username=<Windows user>,password=<Windows password>
#
#    Test the mount from the Linux command line and then unmount the Windows share
#    using 'umount /mnt/<shared folder name>'.
#
#    To automount the Windows share, set $AutoMount = $true.
#
# 4.1 Alternatively add a fstab entry and credentials file on the Grommunio Host.
#    Remember so set $AutoMount = $false.
#
#    /etc/fstab - FSTAB(5)
#    ```
#    //SERVER/SHARE$ /mnt/pst cifs auto,_netdev,rw,credentials=/etc/cifscred.import      0       0
#    ```
#
#    /etc/cifscred.import - MOUNT.CIFS(8)
#    ```
#    domain=DOMAINNAME
#    username=USERNAME
#    password=PASSWORD
#    ```
#
# 5. Rinse and repeat!
#    You will likely run multiple tests before doing the actual migration.
#    To remove all Data from the Mailbox but not deleting the Accounts you can
#    run the following command. GROMOX-MBOP(8)
#             !!! ATTENTION - THIS WILL DESTROY ALL DATA !!!
#    # gromox-mbop foreach.here.mb \( echo-username \) \
#    \( XXXemptyfldXXX --nuke-folders IPM_SUBTREE \) \
#    \( purge-softdelete -r IPM_SUBTREE \) \( purge-datafiles \) \
#    \( vacuum \) \( recalc-sizes \) \( unload \)
#
#    (the "XXX" where placed on purpose as a safe option)
#
# 6. After migration you may want to uninstall the cifs-utils package
#    SUSE: `zypper remove -y cifs-utils`
#    Debian / Ubuntu: `apt remove --purge cifs-utils`
#    EL: `yum remove cifs-utils`
#

#>

# Check below for a individual configuration file so you won't have to make
# changes in this script directly.

# Variables to be set by the user of this script
#
$GrommunioServer = "grommunio.example.com"

# Shared folder for .pst files on Windows
# The Exchange subsystem needs write rights to this directory.
$WinSharedFolder = "\\<server FQDN>\<shared folder name>"

# Shared folder for .pst files on Linux - the mount point
$LinuxSharedFolder = "/mnt/<shared folder name>"

# Login for the grommunio side shell
$LinuxUser = "root"

# For cleartext password authentication, set the $LinuxUser's password.
# If the $LinuxUserPWD contains a ($) sign, escape it with a backtick character (`) like `$.
# Alternatively, use single quotes instead of double quotes. "abc`$123" and 'abc$123' are both valid.
# If the $LinuxUserPWD contains a backtick (`), escape it with a second backtick (`) like `` or use single quotes.
# $LinuxUserPWD = "Secret_root_Password"
# For pubkey authentication without a Passphrase set
# $LinuxUserSSHKey = "C:\grommunio\exch.ppk"
# For pubkey authentication which needs a password set
# $UsePageant = $true

# #$LinuxUserPWD = ""
# $LinuxUserSSHKey = "C:\grommunio\exch.ppk"
# $UsePageant = $true

# ArchiveExport or not
# The Archive folders of a user mailbox is not included in the normal export, 
# so to export these two passes are needed, one with $ArchiveExport false (default value - all current items), 
# one pass with $ArchiveExport true (all archived items for mailbox)
$ArchiveExport = $false

# Import only these mailboxes, an array of mail addresses, case insensitive,
# $IgnoreMboxes will be honored.
# To import all mailboxes leave empty, to import only some mailboxes, populate
# $ImportMboxes or leave empty if you use the file below instead.
#[string] $ImportMboxes = 'TestI1@example.com','Testi2@example.com'
[string] $ImportMboxes = ''

# TODO: Those could all be called via plink.exe
# To populate a list of users present on the grommunio-host:
#  gromox-mbop foreach.mb echo-username > /mnt/pst/exchange2grommunio.import

# Also note that we write the names of successful imports to the 'exchange2grommunio.done'
# file and the names of failed attempts to the 'exchange2grommunio.failed' file.
# This allows you to do something like:
# % cp exchange2grommunio.{done,ignore}; cp exchange2grommunio.{failed,import}

# This file will only be processed if $ImportMboxes is empty, the file exists
# on the UNC Path and isn't empty.
$ImportFile = "exchange2grommunio.import"

# Ignore these mailboxes, an array of mail addresses, case insensitive
# [string] $IgnoreMboxes = 'TestX1@example.com','Testx2@example.com'
[string] $IgnoreMboxes = ''

# The same rules will apply for $IgnoreFile
# To populate this file with already imported Mailboxes:
#  awk '/Import of mailbox.*done./ {print $7}' /mnt/pst/exchange2grommunio.log > /mnt/pst/exchange2grommunio.ignore
$IgnoreFile = "exchange2grommunio.ignore"

# Delete .pst files after import to save space.
$DeletePST = $true

# Wait after each mailbox import and allow exiting.
# No new mailbox is started then, and the question comes when the
# mailboxes in work have finished.
# See $StopMarker how to interrupt migration
$WaitAfterImport = $true

# Stops the script if a mailbox creation or import error occurs
# For unattended import $WaitAfterImport = $false and $StopOnError = $false must be set.
$StopOnError = $true

# Only needed if the script should automount the Windows share on Linux.
# Make sure that the cifs-utils package is installed.
$AutoMount = $true

# Windows user name. Make sure the Windows user exists and has at least read
# permissions on $WinSharedFolder. A domain user is given as "DOMAIN\user"
# or as "user@domain.example".
$WindowsUser = "<Windows user>"

# Password for $WindowsUser.
# If the $WindowsPassword contains a ($) sign, escape it with a backtick character (`) like `$.
# Alternatively, use single quotes instead of double quotes. "abc`$123" and 'abc$123' are both valid.
# If the $WindowsPassword contains a backtick (`), escape it with a second backtick (`) like `` or use single quotes.
$WindowsPassword = "<Windows user password>"

# Create the grommunio mailbox
# LDAP must be configured and also be working. Do test LDAP before import.
$CreateGrommunioMailbox = $false

# Create only the mailboxes, but do not import data
# This sets CreateGrommunioMailbox = $true and $DeletePST = $false
$OnlyCreateGrommunioMailbox = $false

# The language with which all mailboxes are created.
# The languages can be found in: /usr/share/grommunio-admin-api/res/storelangs.json
$MailboxLanguage = "de_DE"

# An organization is needed to create mailboxes when a mailbox has aliases in different domains.
# This is only needed if the script needs to create mailboxes. If no organization is used, leave the variable $Organization empty.
# To create mailboxes in the first organization, use the following command: $Organization = "-o 1"
#$Organization = "-o 1"
$Organization = ""

# Stop marker, if $WaitAfterImport = $false, create this file and migration will be interrupted after the mailboxes in work
$StopMarker = "exchange2grommunio.STOP"

# Write timestamps and summary to this log file.
# Note that we write individual export and import logs to the '$WinSharedFolder\logs\' directory.
$LogFile = "exchange2grommunio.log"

# New-MailboxExportRequest accepts the -Priority parameter.
# Use "Normal" or "High" for Exchange 2010. We found "Normal" is much faster
# than "High".
$MigrationPriority = "Normal"

# If you receive the following error: TooManyBadItemsPermanentException, you should either increase the BadItemLimit or set it to "unlimited".
# The $BadItemLimit variable controls how many bad items are ignored before canceling the export.
$BadItemLimit = 0
#$BadItemLimit = "unlimited"

# Number of mailboxes that are exported and imported at the same time.
# The exports run inside Exchange and the imports on the grommunio server,
# so more threads put more load on both. With $DeletePST = $true the shared
# folder needs space for $Threads .pst files at a time, and for the kept
# files of mailboxes that could not be imported.
# All threads are only kept busy with $WaitAfterImport = $false.
# Use 1 to migrate the mailboxes one after the other.
$Threads = 4

# An import that could not open the .pst file is repeated this many times,
# with a pause of one minute.
$ImportRetries = 3

# Import an existing .pst file instead of exporting the mailbox again.
# This is useful after a failed import, the .pst files of such mailboxes
# are kept. Mind that items of a partly imported mailbox are imported twice.
# Every <address>.pst in the shared folder is taken for a current export.
# Remove the files of mailboxes that must be exported anew.
$ReusePST = $false

# Seconds to wait for Exchange to release the .pst file after an export.
# The mailbox is not imported when the file is still locked after that time.
# Use 0 to wait without limit.
$LockTimeout = 3600

# Note: there is no detection in this code for EX_2016_CU6.
$Exchange_Newer_2016_CU6 = $true

#
# From here on, no code or variables need changing by the user of this script.
#

#
# Use the template below to create the exchange2grommunio.config.ps1 configuration file.
# Place exchange2grommunio.config.ps1 in the same directory as exchange2grommunio.ps1.
# Edit this file to enter your configuration details.
# Then the main script, exchange2grommunio.ps1, can be updated without destroying your configuration.
#
<# SKEL exchange2grommunio.config.ps1
#$GrommunioServer = "grommunio.example.com"
#$WinSharedFolder = "\\<server FQDN>\<shared folder name>"
#$LinuxSharedFolder = "/mnt/<shared folder name>"
#$LinuxUser = "root"
#$LinuxUserPWD = "Secret_root_Password"
#$LinuxUserSSHKey = "C:\grommunio\exch.ppk"
#$UsePageant = $true
#[string] $ImportMboxes = 'TestI1@example.com','Testi2@example.com'
#[string] $ImportMboxes = ''
#$ImportFile = "exchange2grommunio.import"
#$ImportFile = "exchange2grommunio.failed"
#[string] $IgnoreMboxes = ''
#$IgnoreFile = "exchange2grommunio.ignore"
#$IgnoreFile = "exchange2grommunio.done"
#$ArchiveExport = $false
#$DeletePST = $true
#$WaitAfterImport = $true
#$StopOnError = $true
#$AutoMount = $true
#$WindowsUser = "<Windows user>"
#$WindowsPassword = "<Windows user password>"
#$CreateGrommunioMailbox = $false
#$OnlyCreateGrommunioMailbox = $false
#$MailboxLanguage = "de_DE"
#$Organization = ""
#$StopMarker = "exchange2grommunio.STOP"
#$LogFile = "exchange2grommunio.log"
#$MigrationPriority = "Normal"
#$BadItemLimit = 0
#$BadItemLimit = "unlimited"
#$LockTimeout = 3600
#$Threads = 4
#$ImportRetries = 3
#$ReusePST = $false
#>
# This construct works only in main. PS v2.0 does not provide $PSScriptRoot.
#
if (!$PSScriptRoot) {
	$PSScriptRoot = Split-Path $MyInvocation.MyCommand.Path -Parent
}

# Use configuration file named "exchange2grommunio.config.ps1" to override the
# configuration values above instead of changing the values in this script.
if (Test-Path $PSScriptRoot/exchange2grommunio.config.ps1) {
	. $PSScriptRoot/exchange2grommunio.config.ps1
}

# Name of our MailboxExportRequests. Requests with other names are not touched.
$ExportRequestName = "exchange2grommunio"

# Overwrite File locations (after eventually sourcing exchange2grommunio.config.ps1)
$StopMarker = Join-Path -Path $WinSharedFolder -ChildPath $StopMarker
$LogFile = Join-Path -Path $WinSharedFolder -ChildPath $LogFile

# Configure Import/Ignore Arrays from defined filename if the rules apply.
$ImportFile = Join-Path -Path $WinSharedFolder -ChildPath $ImportFile
if ((! $ImportMboxes) -and
	(Test-Path -Path $ImportFile) -and
	((Get-Content $ImportFile|Where-Object {$_.trim() -ne "" } ).Length -gt 0)
	) {
		$ImportMboxes = Get-Content $ImportFile
	}
$IgnoreFile = Join-Path -Path $WinSharedFolder -ChildPath $IgnoreFile
if ((! $IgnoreMboxes) -and
	(Test-Path -Path $IgnoreFile) -and
	((Get-Content $IgnoreFile|Where-Object {$_.trim() -ne "" } ).Length -gt 0)
	) {
		$IgnoreMboxes = Get-Content $IgnoreFile
	}


# Write a time stamp and the string to the log file, also write to screen with color.
#
function Write-MLog
{
	Param(
		[parameter(Mandatory=$True)]
		$LogString,
		[parameter(Mandatory=$True)]
		$Color
	)
	# $Color "none" writes to the log file only
	if ($Color -Ne "none") {
		Write-Host "$LogString" -fore $Color
	}
	# populate log file with error state
	$Level = switch ($Color)
	{
		"green"  { "INFO" }
		"yellow" { "WARN" }
		"red"    { "FAIL" }
		"white"  { "" }
		"none"   { "LOG " }
		default  { "????" }
	}
	# add line to log file
	Add-Content -Path $LogFile -Value "$("[{0:dd/MM/yy} {0:HH:mm:ss}]" -f (Get-Date)) $Level $LogString"
}

function Write-UserLog
{
	Add-Content -Path $ImpLogFile -Value "$("[{0:dd/MM/yy} {0:HH:mm:ss}]" -f (Get-Date)) $args"
}

# Check lock of file by Windows
#
function isLocked
{
	Param(
		[parameter(Mandatory=$True)]
		$filename
	)
	$LockedFile = $False
	$file = Get-Item (Resolve-Path $filename) -Force
	if ($file.Exists) {
		Try {
			$stream = New-Object system.IO.StreamReader $file
		}
		Catch {
			$LockedFile = $True
		}
		if ($LockedFile) {
			return $True
		} else {
			if ($stream) {
				$stream.Close()
			}
			return $False
		}
	}
}

# If we don't set $LinuxUserPWD we should either have pageant running with
# an imported ssh-key or we just use '-key keyfile' with plink.
# https://the.earth.li/~sgtatham/putty/0.83/htmldoc/Chapter7.html#plink
$PLINKARGS = @(
	if ($null -ne $Debug) {
		'-v'
	}
	if ($null -ne $LinuxUserPWD) {
		'-noagent'
		'-pw'
		"$LinuxUserPWD"
	} else {
		'-agent'
		if ($null -eq $UsePageant) {
			'-i'
			"$LinuxUserSSHKey"
		}
	}
		'-ssh'
		'-batch'
		"$LinuxUser@$GrommunioServer"
)

# Quote an argument for the shell on the Linux side.
#
function Quote-ShArg
{
	Param(
		[parameter(Mandatory=$True)]
		$Arg
	)
	return "'" + "$Arg".Replace("'", "'\''") + "'"
}

# Turn an export report into text. PS v2.0 has no ConvertTo-Json.
#
function Format-Report
{
	if ($PowerShellOld) {
		$input | Format-List * | Out-String
	} else {
		$input | ConvertTo-Json
	}
}

# Mount the Windows shared folder via CIFS
#
function Linux-Mount
{
	if ($AutoMount) {
		$LinuxFolder = Quote-ShArg $LinuxSharedFolder
		Write-MLog "mkdir -p $LinuxSharedFolder" green
		if ($PowerShellOld) {
			.\plink.exe @PLINKARGS "mkdir -p $LinuxFolder"
		} else {
			.\plink.exe @PLINKARGS "mkdir -p $LinuxFolder" 2>&1 | Foreach-Object ToString | Tee-Object -Variable TeeVar
			# Save plink output to $LogFile
			Write-MLog "---" none
			Add-Content -Path $LogFile -Value $TeeVar
			Write-MLog "---" none
		}
		$WinFolder = Quote-ShArg $WinSharedFolder.replace('\','/')
		Write-MLog "mount.cifs $LinuxSharedFolder" green
		# The password goes through the SSH channel and not on a command line.
		# PowerShell ends the line with CR LF, mount.cifs would take that for
		# a part of the password.
		$MountUser = "user=$(Quote-ShArg $WindowsUser)"
		if ($WindowsUser -match '^([^\\/@]+)[\\/](.+)$') {
			# mount.cifs may send DOMAIN\user as the user name
			$MountUser = "user=$(Quote-ShArg $Matches[2]),domain=$(Quote-ShArg $Matches[1])"
		}
		$MountCmd = "tr -d '\r\n' | PASSWD_FD=0 mount.cifs -v $WinFolder $LinuxFolder -o $MountUser,ro"
		$OutputEncoding = New-Object System.Text.UTF8Encoding $false
		if ($PowerShellOld) {
			$WindowsPassword | .\plink.exe @PLINKARGS $MountCmd
		} else {
			$WindowsPassword | .\plink.exe @PLINKARGS $MountCmd 2>&1 | Foreach-Object ToString | Tee-Object -Variable TeeVar
			# Save plink output to $LogFile
			Write-MLog "---" none
			Add-Content -Path $LogFile -Value $TeeVar
			Write-MLog "---" none
		}
		Write-MLog "" white
	}
}

# Unmount the Windows shared folder
#
function Linux-Umount
{
	if ($AutoMount) {
		Write-MLog "umount $LinuxSharedFolder" green
		$LinuxFolder = Quote-ShArg $LinuxSharedFolder
		if ($PowerShellOld) {
			.\plink.exe @PLINKARGS "umount $LinuxFolder"
		} else {
			.\plink.exe @PLINKARGS "umount $LinuxFolder" 2>&1 | Foreach-Object ToString | Tee-Object -Variable TeeVar
			# Save plink output to $LogFile
			Write-MLog "---" none
			Add-Content -Path $LogFile -Value $TeeVar
			Write-MLog "---" none
		}
		Write-MLog "" white
	}
}

# Test if the Windows share can be accessed via Linux.
#
function Test-Share
{
	$TestFile = "Test_File_08x15_wh.tst"
	Write-MLog "" white
	# Create the $TestFile on the Windows share.
	echo $TestFile > $WinSharedFolder\$TestFile
	#
	# Test for the existence of the file '$TestFile' on the Linux side.
	$LinuxFile = Quote-ShArg "$LinuxSharedFolder/$TestFile"
	if ($PowerShellOld) {
		.\plink.exe @PLINKARGS "test -f $LinuxFile"
		$CMDExitCode = $lastexitcode
	} else {
		.\plink.exe @PLINKARGS "test -f $LinuxFile"  2>&1 | Foreach-Object ToString | Tee-Object -Variable TeeVar
		$CMDExitCode = $lastexitcode
		# Save plink output to $LogFile
		Write-MLog "---" none
		Add-Content -Path $LogFile -Value $TeeVar
		Write-MLog "---" none
	}
	# Remove the $TestFile.
	Remove-Item -ErrorAction SilentlyContinue -Path $WinSharedFolder\$TestFile -Force
	#
	# Now, checkt if we have found the $TestFile in the $WinSharedFolder?
	if ($CMDExitCode -eq 0) {
		Write-MLog "Success: we are able to access the Windows share '$WinSharedFolder' and the Linux mount '$LinuxSharedFolder'." green
	} else {
		Write-MLog "Error: we can't access the Windows share '$WinSharedFolder' or the Linux mount '$LinuxSharedFolder'." red
		Write-MLog "Fix the error and try again." red
		Linux-Umount
		exit 1
	}
	Write-MLog "" white
}

# Test if plink.exe exists in $PSScriptRoot
#
function Test-Plink
{
	Write-MLog "" white
	# Does plink.exe exist?
	if (!(Test-Path -Path $PSScriptRoot\plink.exe)) {
		Write-MLog "Error: plink.exe not found, need plink.exe in $PSScriptRoot." red
		exit 1
	}
}

# Test if pageant.exe exists in $PSScriptRoot
#
function Test-Pageant
{
	Write-MLog "" white
	# Does pageant.exe exist?
	if (!(Test-Path -Path $PSScriptRoot\pageant.exe)) {
		Write-MLog "Error: pageant.exe not found, need pageant.exe in $PSScriptRoot." red
		exit 1
	}
}

# Test if the Exchange cmdlets are loaded
#
function Test-Exchange
{
	$Exchange_Cmdlets = $false
	if (Get-PSSnapin -Registered Microsoft.Exchange.Management.PowerShell.Admin -ErrorAction SilentlyContinue) {
		# Exchange 2007 cmdlets are loaded
		$Exchange_Cmdlets = $true
	}
	if (Get-PSSnapin -Registered Microsoft.Exchange.Management.PowerShell.E2010 -ErrorAction SilentlyContinue) {
		# Exchange 2010 cmdlets are loaded
		$Exchange_Cmdlets = $true
	}
	if (Get-PSSnapin -Registered Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction SilentlyContinue) {
		# Exchange 2013, 2016, 2019 cmdlets are loaded
		$Exchange_Cmdlets = $true
	}
	if (!$Exchange_Cmdlets) {
		Write-MLog "Error: the Exchange cmdlets are not loaded. Launch this script from an Exchange Admin shell." red
		exit 1
	}
}

# Check if there are any logs / status files from a previous migration in the $WinSharedFolder.
# Currently, we do not have an active logger; write to the console instead.
#
function Test-Previous-Status
{
	$LogPath = (Join-Path -Path $WinSharedFolder -ChildPath logs)
	#
	Write-Host ""
	# Does $LogPath exist? It may contain old status files.
	if (Test-Path -Path $LogPath) {
		Write-Host "Warning: $LogPath found from previous migration." -fore yellow
		$global:PreviousLogsExists = $true
	}
	# Does $LogFile exist?
	if (Test-Path -Path $LogFile) {
		Write-Host "Warning: $LogFile found from previous migration." -fore yellow
		$global:PreviousLogsExists = $true
	}
	# Does $WinSharedFolder\exchange2grommunio.done exist? It may contain old state.
	if (Test-Path -Path $WinSharedFolder\exchange2grommunio.done) {
		Write-Host "Warning: $WinSharedFolder\exchange2grommunio.done found from previous migration." -fore yellow
		$global:PreviousLogsExists = $true
	}
	# Does $WinSharedFolder\exchange2grommunio.failed exist? It may contain old state.
	if (Test-Path -Path $WinSharedFolder\exchange2grommunio.failed) {
		Write-Host "Warning: $WinSharedFolder\exchange2grommunio.failed found from previous migration." -fore yellow
		$global:PreviousLogsExists = $true
	}
	if ($global:PreviousLogsExists) {
		Write-Host ""
		Write-Host "Note: Log and / or status files from an previous migration exist. See the messages above." -fore yellow
		Write-Host "Decide to remove / rename this files and directory to get a fresh migration state." -fore yellow
		Write-Host ""
		$OK = $false
	} else {
		$OK = $true
	}
	while (!$OK) {
		$decision = $(Write-Host "Do you want to proceed with with the migration [Y]es [A]bort " -NoNewLine; Read-Host)
		$decision = $decision.ToUpper()
		switch ($decision) {
		"Y" {
			Write-Host "Continue with the migration process." -fore green
			$OK = $true
			}
		"A" {
			Write-Host ""
			Write-Host "1. To get a fresh migration state, remove or rename the old files and directory."
			Write-Host "2. After the clean-up, start the migration process again."
			Write-Host "   Exiting upon request." -fore yellow
			Write-Host ""
			exit 2
			}
		}
	}
}

# Quote an argument for the command line of a Windows program.
#
function Quote-WinArg
{
	Param(
		[parameter(Mandatory=$True)]
		$Arg
	)
	if ($Arg -notmatch '[\s"]') {
		return $Arg
	}
	$Arg = $Arg -replace '(\\*)"', '$1$1\"'
	$Arg = $Arg -replace '(\\+)$', '$1$1'
	return '"' + $Arg + '"'
}

# Print new lines of a running import and collect them for the logs.
#
function Read-ImportOutput
{
	Param(
		[parameter(Mandatory=$True)]
		$Job,
		[parameter(Mandatory=$True)]
		$Final
	)
	$Text = ""
	$Stream = $null
	Try {
		$Stream = New-Object System.IO.FileStream($Job.OutFile, 'Open', 'Read', 'ReadWrite')
		$Length = $Stream.Length - $Job.OutPos
		if ($Length -gt 0) {
			$Buffer = New-Object byte[] $Length
			[void]$Stream.Seek($Job.OutPos, 'Begin')
			$Length = $Stream.Read($Buffer, 0, $Length)
			if (!$Final) {
				# Leave an unfinished line for the next round
				$Length = [Array]::LastIndexOf($Buffer, [byte]10, $Length - 1) + 1
			}
			$Text = [System.Text.Encoding]::UTF8.GetString($Buffer, 0, $Length)
			$Job.OutPos += $Length
		}
	}
	Catch {
		if ($Final) {
			Write-MLog "Warning: output of the import of $($Job.Mbox) could not be read." yellow
		}
	}
	Finally {
		if ($Stream) {
			$Stream.Close()
		}
	}
	if ($Final -and (Test-Path -Path ($Job.OutFile + ".err"))) {
		# Messages of plink itself
		$Text += [System.IO.File]::ReadAllText($Job.OutFile + ".err")
	}
	foreach ($Line in ($Text -split "`r?`n")) {
		if ($Line -eq "") {
			continue
		}
		[void]$Job.Output.Add($Line)
		if ($Threads -gt 1) {
			Write-Host "[$($Job.Mbox)] $Line"
		} else {
			Write-Host $Line
		}
	}
}

# Clean up and request the export of a mailbox.
#
function Start-Mailbox
{
	Param(
		[parameter(Mandatory=$True)]
		$Job
	)
	$MigMBox = $Job.Mbox

	Write-MLog "" white
	# Clean up before exporting a mailbox
	# Remove our old MailboxExportRequest of this mailbox
	Write-MLog "Removing old MailboxExportRequest of $MigMBox." green
	$OldRequest = Get-MailboxExportRequest -Mailbox $Job.ExportMbox -Name $ExportRequestName -ErrorAction SilentlyContinue
	# The .pst file of an unfinished export is not complete
	$Complete = (!$OldRequest) -or ("$($OldRequest.Status)" -eq "Completed")
	if ($OldRequest) {
		$OldRequest | Remove-MailboxExportRequest -Confirm:$false
	}

	if ($OnlyCreateGrommunioMailbox) {
		$Job.State = "create"
		return
	}
	$script:MailboxesTotal++

	if ($ReusePST -and $Complete -and (Test-Path -Path $Job.Pst)) {
		Write-MLog "Using the existing $MigMBox.pst file, the mailbox is not exported again." yellow
		$Job.Size = [math]::ceiling($(Get-Item $Job.Pst).length/(1024*1024))
		$Job.LockStart = (GET-DATE)
		$Job.State = "unlock"
		return
	}

	# Remove old / orphaned .pst file
	if (Test-Path -Path $Job.Pst) {
		Remove-Item -ErrorAction SilentlyContinue -Path $Job.Pst
		Write-MLog "Removing outdated $MigMBox.pst file." yellow
	}
	Write-MLog "" white

	# Create a .pst file for every mailbox found on system.
	#
	$exportType = if ($ArchiveExport) { "archive mailbox" } else { "primary mailbox" }
	Write-MLog "Exporting $exportType $MigMBox to file $MigMBox.pst..." green

	# Exchange 2010 only supports "Normal, High" for the -Priority parameter
	#
	$Job.ExportStart = (GET-DATE)
	# Define base parameters
	$exportParams = @{
		Mailbox         = $Job.ExportMbox
		Name            = $ExportRequestName
		FilePath        = $Job.Pst
		Priority        = $MigrationPriority
		ExcludeDumpster = $true
		BadItemLimit    = $BadItemLimit
	}
	# Add -IsArchive only if $ArchiveExport is $true
	if ($ArchiveExport) {
		$exportParams['IsArchive'] = $true
	}	

	$expRequest = New-MailboxExportRequest @exportParams
	$expRequest | Format-Table -HideTableHeaders | Out-Host
	if (!$expRequest) {
		# Give up at once in Step-Export
		$Job.Missing = 30
	}
	$Job.State = "export"
}

# Look after a running export.
#
function Step-Export
{
	Param(
		[parameter(Mandatory=$True)]
		$Job
	)
	$MigMBox = $Job.Mbox
	$ExpLogFile = $Job.ExpLogFile

	# We probably should include a timeout to detect hanging exports.
	$expRequest = Get-MailboxExportRequest -Mailbox $Job.ExportMbox -Name $ExportRequestName -ErrorAction SilentlyContinue
	if (!$expRequest) {
		# Not created, or removed by somebody else
		$Job.Missing++
		if ($Job.Missing -lt 30) {
			return
		}
		$expStatus = "Missing"
	} else {
		$Job.Missing = 0
		$expStatus = "$($expRequest.Status)"
		$expPercent = [int]($expRequest | Get-MailboxExportRequestStatistics).PercentComplete
		Write-Progress -Id $Job.Slot -Activity "Export: $MigMBox" -Status "$expPercent% Complete:" -PercentComplete $expPercent;
		Write-Debug "DEBUG: $MigMBox $expStatus / $expPercent"
	}
	# https://learn.microsoft.com/en-us/powershell/module/exchange/get-mailboxexportrequest?view=exchange-ps#-status
	$ExportOK = $false
	if ($expStatus -eq "Completed") {
		$ExportOK = $true
	} elseif ($expStatus -eq "CompletedWithWarning") {
		Write-MLog "Warning: Export Result of ${MigMBox}: $expStatus" yellow
		$ExportOK = $true
	} elseif (@("AutoSuspended","Failed","Suspended","Missing") -contains $expStatus) {
		Write-MLog "Error: Export Result of ${MigMBox}: $expStatus" red
		if ($expRequest) {
			$expRequest | Get-MailboxExportRequestStatistics -IncludeReport -Diagnostic | Format-Report | Add-Content -Path ($ExpLogFile + ".diagnostic")
		}
	} else {
		return
	}
	# End display of progress bar
	Write-Progress -Id $Job.Slot -Completed -Activity "Export: $MigMBox"

	# Export
	if ($expRequest) {
		$expRequest | Get-MailboxExportRequestStatistics -IncludeReport | Format-Report | Add-Content -Path $ExpLogFile
		$expRequest | Remove-MailboxExportRequest -Confirm:$false
	}
	$Duration = [math]::ceiling($(NEW-TIMESPAN -Start $Job.ExportStart -End (GET-DATE)).TotalSeconds)
	Write-MLog "Export of mailbox $MigMBox took $Duration seconds." green

	# Show size of exported mailbox in MB.
	if (Test-Path -Path $Job.Pst) {
		if ((Get-Item $Job.Pst).length -gt 0mb) {
			$Job.Size = [math]::ceiling($(Get-Item $Job.Pst).length/(1024*1024))
			Write-MLog "Size of mailbox $MigMBox.pst is $($Job.Size) MB" green
		}
	} elseif ($ExportOK) {
		Write-MLog "Error mailbox $MigMBox.pst do not exist!" red
		$ExportOK = $false
	}

	if ($ExportOK) {
		Write-Mlog "Wait until the file lock of $MigMBox.pst is released." yellow
		$Job.LockStart = (GET-DATE)
		$Job.State = "unlock"
		Step-Unlock $Job
		return
	}
	# A partial file must not be taken for an export later on
	Remove-Item -ErrorAction SilentlyContinue -Path $Job.Pst
	if (Test-Path -Path $Job.Pst) {
		Write-MLog "Warning: the incomplete $MigMBox.pst could not be removed." yellow
	}
	$script:MailboxesExportFailed++
	$script:ExportErrorsMBX += $MigMBox + ", "
	# Do not import this mailbox
	$Job.Skip = $true
	$Job.State = "create"
}

# Wait until the file lock of the .pst file is released.
#
function Step-Unlock
{
	Param(
		[parameter(Mandatory=$True)]
		$Job
	)
	$MigMBox = $Job.Mbox
	$Waited = [math]::floor($(NEW-TIMESPAN -Start $Job.LockStart -End (GET-DATE)).TotalSeconds)

	if (!(isLocked $Job.Pst)) {
		Write-Progress -Id $Job.Slot -Completed -Activity "Unlock: $MigMBox"
		Write-MLog "PST lock of $MigMBox.pst cleared, after $Waited seconds." green
		$script:MailboxesExported++
		$Job.Unlocked = $true
		$Job.State = "create"
		return
	}
	if (($LockTimeout -le 0) -or ($Waited -lt $LockTimeout)) {
		Write-Progress -Id $Job.Slot -Activity "Unlock: $MigMBox" -Status "Locked for $Waited seconds"
		return
	}
	Write-Progress -Id $Job.Slot -Completed -Activity "Unlock: $MigMBox"
	Write-MLog "Error: $MigMBox.pst is still locked after $Waited seconds, mailbox is not imported." red
	$script:MailboxesExportFailed++
	$script:ExportErrorsMBX += $MigMBox + ", "
	$Job.Skip = $true
	$Job.State = "create"
}

# If requested, create the grommunio mailbox. Then start the import.
#
function Step-Create
{
	Param(
		[parameter(Mandatory=$True)]
		$Job
	)
	$MigMBox = $Job.Mbox

	if ($CreateGrommunioMailbox) {
		Write-MLog "Create grommunio mailbox: $MigMBox." green
		$CreateCmd = "grommunio-admin ldap downsync -l $(Quote-ShArg $MailboxLanguage) $(Quote-ShArg $MigMBox) $Organization"
		if ($PowerShellOld) {
			.\plink.exe @PLINKARGS $CreateCmd | Out-Host
			$CMDExitCode = $lastexitcode
		} else {
			.\plink.exe @PLINKARGS $CreateCmd 2>&1 | Foreach-Object ToString | Tee-Object -Variable TeeVar | Out-Host
			$CMDExitCode = $lastexitcode
			# Save plink output to $LogFile
			Write-MLog "---" none
			Add-Content -Path $LogFile -Value $TeeVar
			Write-MLog "---" none
		}
		if ($CMDExitCode -eq 0) {
			Write-Mlog "Mailbox: $MigMBox created successfully." green
			$script:MailboxesCreated++
		} else {
			Write-MLog "Creation of mailbox: $MigMBox failed." red
			$script:MailboxesCreateFailed++
			$script:CreateErrorsMBX += $MigMBox + ", "
			if ($StopOnError) {
				$script:WaitAfterImport = $true
			}
			# If we get a create error, do not import the mailbox.
			$Job.Skip = $true
		}
	}

	if ($Job.Skip -or $OnlyCreateGrommunioMailbox) {
		$Job.State = "done"
		return
	}
	$Job.ImportStart = (GET-DATE)
	Start-Import $Job
}

# Using plink, start importing this mailbox and .pst
# file on the grommunio host.
#
function Start-Import
{
	Param(
		[parameter(Mandatory=$True)]
		$Job
	)
	$MigMBox = $Job.Mbox
	$ImpLogFile = $Job.ImpLogFile

	Write-MLog "" white
	Write-MLog "Starting import of mailbox: $MigMBox in grommunio." green
	Write-UserLog "Starting import of mailbox: $MigMBox in grommunio."
	Write-UserLog ""
	# The CIFS client may see the lock a little longer than Windows.
	# Give it up to 60 seconds before the import is started.
	$LinuxPST = Quote-ShArg "$LinuxSharedFolder/$MigMBox.pst"
	$ImportCmd = "n=0; until head -c 1 $LinuxPST >/dev/null 2>&1; do [ -e $LinuxPST ] || break; n=`$((n+1)); [ `$n -ge 30 ] && break; sleep 2; done; gromox-e2ghelper -u $(Quote-ShArg $MigMBox) -- -s $LinuxPST 2>&1"
	$ArgList = @($PLINKARGS | Where-Object { "$_" -ne "" }) + $ImportCmd
	$ArgLine = ($ArgList | ForEach-Object { Quote-WinArg "$_" }) -join " "
	$Job.Try++
	$Job.OutPos = 0
	$Job.Output = New-Object System.Collections.ArrayList
	# The import runs in the background, its output goes to a file.
	# The empty input keeps plink away from the keyboard.
	[System.IO.File]::WriteAllBytes($Job.OutFile + ".in", (New-Object byte[] 0))
	$Job.Process = Start-Process -FilePath (Join-Path -Path $PSScriptRoot -ChildPath plink.exe) -ArgumentList $ArgLine -NoNewWindow -PassThru -RedirectStandardInput ($Job.OutFile + ".in") -RedirectStandardOutput $Job.OutFile -RedirectStandardError ($Job.OutFile + ".err")
	if ($Job.Process) {
		# Without the handle the exit code is lost
		[void]$Job.Process.Handle
	}
	$Job.State = "import"
}

# Look after a running import.
#
function Step-Import
{
	Param(
		[parameter(Mandatory=$True)]
		$Job
	)
	$MigMBox = $Job.Mbox
	$ImpLogFile = $Job.ImpLogFile

	$CMDExitCode = 1
	if ($Job.Process) {
		if (!$Job.Process.HasExited) {
			Read-ImportOutput $Job $false
			$Running = [math]::floor($(NEW-TIMESPAN -Start $Job.ImportStart -End (GET-DATE)).TotalSeconds)
			Write-Progress -Id $Job.Slot -Activity "Import: $MigMBox" -Status "Running for $Running seconds"
			return
		}
		$Job.Process.WaitForExit()
		$CMDExitCode = $Job.Process.ExitCode
		Read-ImportOutput $Job $true
	}
	Write-Progress -Id $Job.Slot -Completed -Activity "Import: $MigMBox"
	Remove-Item -ErrorAction SilentlyContinue -Path $Job.OutFile, ($Job.OutFile + ".err"), ($Job.OutFile + ".in")
	# Save plink output to $LogFile
	Write-MLog "---" none
	Add-Content -Path $LogFile -Value $Job.Output
	Add-Content -Path $ImpLogFile -Value $Job.Output
	Write-MLog "---" none

	if (($CMDExitCode -ne 0) -and ($Job.Try -le $ImportRetries) -and (($Job.Output -join "`n") -match "Could not open.*Device or resource busy")) {
		# Nothing was imported so far, another try does no harm
		Write-MLog "Import of mailbox: $MigMBox could not open the .pst file, next try in 60 seconds." yellow
		Write-UserLog "Import of mailbox: $MigMBox could not open the .pst file, next try in 60 seconds."
		$Job.RetryDate = (GET-DATE).AddSeconds(60)
		$Job.State = "retry"
		return
	}
	if ($CMDExitCode -eq 0) {
		$Job.ImportOK = $true
		Write-MLog "Import of mailbox: $MigMBox done." green
		Write-UserLog "Import of mailbox: $MigMBox done."
		Add-Content -Path (Join-Path -Path $WinSharedFolder -ChildPath exchange2grommunio.done) -Value $MigMbox
		$script:MailboxesImported++
		$script:MailboxesMB += $Job.Size
	} else {
		Write-MLog "Mailbox: $MigMBox imported with errors." red
		Write-UserLog "Mailbox: $MigMBox imported with errors."
		$script:MailboxesImportFailed++
		Add-Content -Path (Join-Path -Path $WinSharedFolder -ChildPath exchange2grommunio.failed) -Value $MigMbox
		$script:ImportErrorsMBX += $MigMBox + ", "
		# Wait for admin to make a decision.
		if ($StopOnError) {
			$script:WaitAfterImport = $true
		}
	}
	# Show import time in seconds.
	$Duration = [math]::ceiling($(NEW-TIMESPAN -Start $Job.ImportStart -End (GET-DATE)).TotalSeconds)
	Write-MLog "Import of mailbox $MigMBox took $Duration seconds." green
	Write-UserLog "Import of mailbox $MigMBox took $Duration seconds."
	$Job.State = "done"
}

# The work on a mailbox has ended, with or without success.
#
function Stop-Mailbox
{
	Param(
		[parameter(Mandatory=$True)]
		$Job
	)
	$MigMBox = $Job.Mbox

	if ($DeletePST -and $Job.ImportOK) {
		Write-MLog "Remove the imported .pst file: $($Job.Pst) to save disk space." green
		if (Test-Path -Path $Job.Pst) {
			Remove-Item -ErrorAction SilentlyContinue -Path $Job.Pst
		} else {
			Write-MLog "Error .pst file: $($Job.Pst) not found." red
		}
	} elseif ($Job.Unlocked -and !$Job.ImportOK) {
		Write-MLog "Keeping $($Job.Pst), the mailbox was not imported." yellow
	}
	Write-MLog "" white
	Write-MLog "Total of $MailboxesTotal mailboxes processed, $MailboxesSkipped mailboxes skipped, $MailboxesCreated mailboxes created, $MailboxesImported mailboxes imported, " yellow
	Write-MLog "$MailboxesCreateFailed mailboxes creation failed, $MailboxesImportFailed imports failed. $MailboxesMB MB of mailbox data imported." yellow
	Write-MLog "" white

	# if $StopMarker exists, interrupt migration and ask the Admin
	if (Test-Path -Path $StopMarker) {
		$script:WaitAfterImport = $true
		Write-MLog "Stop marker: $StopMarker found, interrupting migration." yellow
	}
}

# The Main code
#
# Do we use an old PowerShell == Version 2.0?
#
$PowerShellOld = ($PSVersionTable.PSVersion.Major -eq 2)

# Test if $WinSharedFolder is a valid path
#
if (!( $(Try { Test-Path $WinSharedFolder.trim() } Catch { $false }) )) {  #Returns $false if $null, "" or " "
	Write-Host ""
	Write-Host "'$WinSharedFolder' is not a valid path, please update variable `$WinSharedFolder and try again." -fore red
	exit 1
}

# Raise a warning if logs / status files from previous migrations exist.
$global:PreviousLogsExists = $false
Test-Previous-Status

# Initialize variables for statistics
#
$MailboxesTotal = 0
$MailboxesSkipped = 0
$MailboxesCreated = 0
$MailboxesCreateFailed = 0
$MailboxesImported = 0
$MailboxesImportFailed = 0
$MailboxesExported = 0
$MailboxesExportFailed = 0
$MailboxesMB = 0
$MailboxesExSystem = 0
$SkipExSystemMBX = ""
$CreateErrorsMBX = ""
$ImportErrorsMBX = ""
$ExportErrorsMBX = ""
$ScriptStartDate = (GET-DATE)

# Create / append Log
#
Write-MLog "" none
Write-MLog "" none
Write-MLog "===========================================================================" none
Write-MLog "" white
Write-MLog "" white
Write-Mlog "***** Exchange to grommunio Migration *****" green
Write-MLog "" white

if ($PowerShellOld) {
	Write-Mlog "We use an old V2.x PowerShell" yellow
} else {
	Write-Mlog "We use a new PowerShell, V.: $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)" green
}
Write-MLog "" white

if ($OnlyCreateGrommunioMailbox ) {
	$DeletePST = $false
	$CreateGrommunioMailbox = $true
}

$Number = 0
if (![int]::TryParse("$Threads", [ref]$Number) -or ($Number -lt 1)) {
	Write-MLog "Invalid `$Threads '$Threads', using 1." yellow
	$Number = 1
}
$Threads = $Number

# Remove all spaces before and after the mail address lists
#
$ImportMboxes = $ImportMboxes.trim()
$IgnoreMboxes = $IgnoreMboxes.trim()

# Whole addresses, so that ann@example.com is not found in joann@example.com
$ImportList = @($ImportMboxes.ToLower() -split '[\s,;]+' | Where-Object { $_ })
$IgnoreList = @($IgnoreMboxes.ToLower() -split '[\s,;]+' | Where-Object { $_ })

# Document settings in log
#
Write-MLog "Settings" none
Write-MLog "`$GrommunioServer ...........: $GrommunioServer" none
Write-MLog "`$WinSharedFolder ...........: $WinSharedFolder" none
Write-MLog "`$LinuxSharedFolder .........: $LinuxSharedFolder" none
Write-MLog "`$LinuxUser .................: $LinuxUser" none
Write-MLog "`$ImportMboxes ..............: $ImportMboxes" none
Write-MLog "`$IgnoreMboxes ..............: $IgnoreMboxes" none
Write-MLog "`$ArchiveExport..............: $ArchiveExport" none
Write-MLog "`$DeletePST .................: $DeletePST" none
Write-MLog "`$WaitAfterImport ...........: $WaitAfterImport" none
Write-MLog "`$StopOnError ...............: $StopOnError" none
Write-MLog "`$AutoMount .................: $AutoMount" none
Write-MLog "`$WindowsUser ...............: $WindowsUser" none
Write-MLog "`$CreateGrommunioMailbox ....: $CreateGrommunioMailbox" none
Write-MLog "`$OnlyCreateGrommunioMailbox : $OnlyCreateGrommunioMailbox" none
Write-MLog "`$MailboxLanguage ...........: $MailboxLanguage" none
Write-MLog "`$StopMarker ................: $StopMarker" none

Write-MLog "`$LogFile ...................: $LogFile" none
Write-MLog "`$MigrationPriority .........: $MigrationPriority" none
Write-MLog "`$Organization ..............: $Organization" none
Write-MLog "`$BadItemLimit ..............: $BadItemLimit" none
Write-MLog "`$LockTimeout ...............: $LockTimeout" none
Write-MLog "`$Threads ...................: $Threads" none
Write-MLog "`$ImportRetries .............: $ImportRetries" none
Write-MLog "`$ReusePST ..................: $ReusePST" none
Write-MLog "" none
Write-MLog "`$PowerShellOld .............: $PowerShellOld" none
Write-MLog "`$PSScriptRoot ..............: $PSScriptRoot" none
Write-MLog "`$Exchange_Newer_2016_CU6....: $Exchange_Newer_2016_CU6" none
Write-MLog "`$PreviousLogsExists ........: $global:PreviousLogsExists" none
Write-MLog "" none

# Check for prerequisites
#
Test-Plink
if ($UsePageant) {
	# A running pageant.exe takes the key over
	if ($LinuxUserSSHKey -or !(Get-Process -ErrorAction SilentlyContinue pageant)) {
		Test-Pageant
		if ($LinuxUserSSHKey) {
			& "$PSScriptRoot\pageant.exe" $LinuxUserSSHKey
		} else {
			& "$PSScriptRoot\pageant.exe"
		}
		Start-Sleep -Seconds 1
	}
	# is pageant.exe running?
	if (!(Get-Process -ErrorAction SilentlyContinue pageant)) {
		Write-MLog "Error: pageant.exe not running/couldn't be started, either set `$LinuxUserPWD or start pageant.exe manually and import the key." red
		exit 1
	}
}
Test-Exchange
Linux-Mount
Test-Share

$LogPath = (Join-Path -Path $WinSharedFolder -ChildPath logs)
New-Item -Path $LogPath -ErrorAction SilentlyContinue -Type Directory | Out-Null

#
# The migration loop
#
# Up to $Threads mailboxes are in work at a time. Exchange exports them on
# its own and the imports run as background processes, so this loop only
# starts the next step of each mailbox and looks after the running ones.
#
# Set parameter -ResultSize Unlimited. This will return all mailboxes rather than just the first 1000.
$Mailboxes = @(Get-Mailbox -ResultSize Unlimited | Sort-Object -Property Alias)
$NextMailbox = 0
$Jobs = @()
# No new mailbox is started while we wait to ask the Admin
$Pause = $false

while ($true) {
	while ((!$Pause) -and ($Jobs.Count -lt $Threads) -and ($NextMailbox -lt $Mailboxes.Count)) {
		$Mailbox = $Mailboxes[$NextMailbox]
		$NextMailbox++
		$MigMBox = $Mailbox.PrimarySmtpAddress.ToString().ToLower()
		# $MigMBox is now in lower case

		if ($ImportList.Count -gt 0) {
			# Use $ImportMboxes only if it contains a minimum of one mail address
			if ($ImportList -contains $MigMBox) {
				Write-MLog "Mailbox: $MigMBox found in `$ImportMboxes list." green
			} else {
				$MailboxesSkipped++
				$MailboxesTotal++
				Write-MLog "Ignoring mailbox: $MigMBox, mailbox not in `$ImportMboxes list." yellow
				continue
			}
		} # if ($ImportList.Count -gt 0)

		if ($IgnoreList -contains $MigMBox) {
			$MailboxesSkipped++
			$MailboxesTotal++
			Write-MLog "Ignoring mailbox: $MigMBox, found mailbox in `$IgnoreMboxes list." yellow
			continue
		}

		# This is experimental, ignore all internal/system mailboxes on this Exchange system.
		if ($MigMBox -match 'healthmailbox|systemmailbox|federatedemail|msexchdiscovery|msexchapproval') {
			$MailboxesSkipped++
			$MailboxesTotal++
			$MailboxesExSystem++
			$SkipExSystemMBX += $MigMBox + ", "
			Write-MLog "Ignoring mailbox: $MigMBox, it is an Exchange system mailbox." green
			continue
		}

		# -Mailbox
		#
		# The Mailbox parameter specifies the source mailbox where the
		# contents are being exported from.
		#
		# In Exchange 2016 CU7 or later, this parameter is the type
		# MailboxLocationIdParameter, so the easiest value that you can
		# use to identify the mailbox is the Alias value.
		#
		# In Exchange 2016 CU6 or earlier, this parameter is the type
		# MailboxOrMailUserIdParameter, so you can use any value that
		# uniquely identifies the mailbox.
		#
		# https://docs.microsoft.com/en-us/powershell/module/exchange/new-mailboxexportrequest?view=exchange-ps
		#
		$ExportMbox = $Mailbox
		if ($Exchange_Newer_2016_CU6) {
			$ExportMbox = $Mailbox.Alias
		}

		# The slot number tells the progress bars apart
		$Slot = 1
		while (@($Jobs | Where-Object { $_.Slot -eq $Slot }).Count -gt 0) {
			$Slot++
		}
		$ImpLogFile = Join-Path -Path $LogPath -ChildPath ($MigMbox + "." + (Get-Date -Format yyyyMMdd) + ".import.log")
		$ExpLogFile = Join-Path -Path $LogPath -ChildPath ($MigMbox + "." + (Get-Date -Format yyyyMMdd) + ".export.json")
		Write-Debug "`nMigMBox: $MigMBox`nImpLogFile: $ImpLogFile`nExpLogFile: $ExpLogFile"
		$Job = @{
			Mbox = $MigMBox
			ExportMbox = $ExportMbox
			Slot = $Slot
			State = ""
			Pst = "$WinSharedFolder\$MigMBox.pst"
			ImpLogFile = $ImpLogFile
			ExpLogFile = $ExpLogFile
			OutFile = $ImpLogFile + ".tmp"
			Size = 0
			Missing = 0
			Try = 0
			Skip = $false
			Unlocked = $false
			ImportOK = $false
		}
		Start-Mailbox $Job
		$Jobs += $Job
	}

	foreach ($Job in $Jobs) {
		switch ($Job.State) {
		"export" { Step-Export $Job }
		"unlock" { Step-Unlock $Job }
		"import" { Step-Import $Job }
		"retry" {
			if ((GET-DATE) -ge $Job.RetryDate) {
				Start-Import $Job
			}
		}
		}
		# A step above may have moved the mailbox on, do not wait a round
		if ($Job.State -eq "create") {
			Step-Create $Job
		}
	}

	$Finished = @($Jobs | Where-Object { $_.State -eq "done" })
	$Jobs = @($Jobs | Where-Object { $_.State -ne "done" })
	foreach ($Job in $Finished) {
		Stop-Mailbox $Job
	}
	if (($Finished.Count -gt 0) -and $WaitAfterImport) {
		# Let the other mailboxes in work finish, then ask
		$Pause = $true
	}

	if ($Jobs.Count -gt 0) {
		Start-Sleep -Seconds 1
		continue
	}
	if (!$Pause) {
		if ($NextMailbox -ge $Mailboxes.Count) {
			break
		}
		continue
	}
	$Pause = $false
	if (!$WaitAfterImport) {
		continue
	}
	Write-MLog "" white
	$decision = "Y"
	$OK = $false
	while (!$OK) {
		Write-MLog "Do you want to proceed with the next mailbox [Y]es [A]bort [C]ontinue? " none
		$decision = $(Write-Host "Do you want to proceed with the next mailbox [Y]es [A]bort [C]ontinue? " -fore yellow -NoNewLine; Read-Host)
		$decision = $decision.ToUpper()
		switch ($decision) {
		"Y" {
			Write-MLog "Import next mailbox" green
			$OK = $true
		}
		"A" {
			Write-MLog "Exiting upon request." red
			$OK = $true
		}
		"C" {
			Write-MLog "Continue without prompts until an error" green
			$WaitAfterImport = $false
			$OK = $true
		}
		}
	}
	if ($decision -eq "A") {
		break
	}
}

Linux-Umount

# Remove our "Completed" MailboxExportRequests.
#
Get-MailboxExportRequest -Name $ExportRequestName | Where-Object {$_.status -eq "Completed"} | Remove-MailboxExportRequest -Confirm:$false

# Calculate script run time
#
$ScriptEndDate = (GET-DATE)
$ScriptDuration = [math]::ceiling($(NEW-TIMESPAN -Start $ScriptStartDate -End $ScriptEndDate).TotalMinutes)

# Print summary
#
Write-MLog "" white
Write-MLog "Total of $MailboxesTotal mailboxes processed" green
Write-MLog "$MailboxesSkipped mailboxes skipped" yellow
if ($CreateGrommunioMailbox) {
	Write-MLog "$MailboxesCreated mailboxes created" green
	if ($MailboxesCreateFailed -ne 0) {
		Write-MLog "$MailboxesCreateFailed mailboxes creation failed" red
		Write-MLog "Affected mailboxes: $CreateErrorsMBX" red
	}
}
# Experimental, skip Exchange system mailboxes
if ($MailboxesExSystem -ne 0) {
	Write-MLog "$MailboxesExSystem Exchange system mailboxes skipped" green
	Write-Mlog "Affected mailboxes: $SkipExSystemMBX" green
}
# Show number of imported mailboxes
Write-MLog "$MailboxesImported mailboxes imported" green
if ($MailboxesImportFailed -ne 0) {
	Write-MLog "$MailboxesImportFailed mailboxes imported with errors or import failed" red
	Write-Mlog "Affected mailboxes: $ImportErrorsMBX" red
}
# Show failed mailboxes
if ($MailboxesExportFailed -ne 0) {
	Write-MLog "$MailboxesExportFailed mailboxes couldn't be exported" red
	Write-Mlog "Affected mailboxes: $ExportErrorsMBX" red
}
Write-MLog "Imported a total of $MailboxesMB MB of mailbox data" green
Write-MLog "Total run time: $ScriptDuration minutes. Started: $ScriptStartDate, ended: $ScriptEndDate." green
Write-MLog "" white
Write-MLog "Remove possibly orphaned .pst files from $WinSharedFolder" yellow
Write-MLog "Import finished." green
Write-MLog "" white
