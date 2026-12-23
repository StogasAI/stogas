# Install the stogas CLI on Windows:
#
#   irm https://raw.githubusercontent.com/StogasAI/stogas/main/install.ps1 | iex
#
# $env:STOGAS_VERSION installs another release than the one named below, and $env:STOGAS_INSTALL_DIR
# installs into that directory instead of %LOCALAPPDATA%\Programs\stogas. The script adds the
# directory to your user PATH.
#
# The script names one release and the SHA-512 of each of its archives, so whoever replaces an
# archive or publishes a release in our name changes nothing that it installs. We write both here,
# in a signed commit, after we checked the release's build proofs. Another release is checked
# against its own manifest, which only catches a damaged download.
#
# A script can't prove itself. https://stogas.ai/docs/cli#install shows how to check an archive
# with a tool that you already trust.
& {
	# A strict mode that the user's profile sets would apply here too.
	Set-StrictMode -Off
	$ErrorActionPreference = 'Stop'
	$ProgressPreference = 'SilentlyContinue'
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
	$repository = 'https://github.com/StogasAI/stogas'
	# `release/publish.py scripts` writes these.
	$pinned = '0.1.0-alpha.17'
	$sha512 = @{
		'windows-amd64' = 'fc9a4722b2ade54978932e2002fd11b61307c9c502e061260427f916c46282434595aa0f1b0b1114278514de32a17020bf6155a9120404d7feb5e0290e50d489'
		'windows-arm64' = 'be582f4c70c7788d171df830a6b869d9d382f271f387913b4a0c4b13a036a73ffd538d2c45788116aad8965e9da3a0168935682391320995662fd2ab47c47a09'
	}

	$version = if ($env:STOGAS_VERSION) { $env:STOGAS_VERSION -replace '^v' } else { $pinned }
	# The version goes into file names and addresses.
	if ($version -notmatch '^[0-9][0-9A-Za-z.-]*\z') { throw "$version is not a version, such as 1.2.3" }
	# The registry names the machine's own processor, also to a program that Windows on Arm emulates.
	$processor = (Get-ItemProperty -LiteralPath 'registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').PROCESSOR_ARCHITECTURE
	$platform = switch ($processor) {
		'AMD64' { 'windows-amd64' }
		'ARM64' { 'windows-arm64' }
		default { throw "No release for $processor processors" }
	}
	$name = "stogas-cli-v$version-$platform"

	$work = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
	New-Item -ItemType Directory -Path $work | Out-Null
	try {
		$limits = @{ TimeoutSec = 30 }
		# Only PowerShell 7.4 and later can also end a download that stalls.
		if ((Get-Command Invoke-WebRequest).Parameters.ContainsKey('OperationTimeoutSeconds')) {
			$limits.OperationTimeoutSeconds = 30
		}
		# GitHub sends a download on to a signed link, which it caches and can still hand out once the
		# link has expired (status 618). A new query gets a new link.
		$download = {
			param($file)
			$path = Join-Path $work $file
			$query = ''
			foreach ($pause in 1, 2, 4, 0) {
				try {
					Invoke-WebRequest "$repository/releases/download/v$version/$file$query" -OutFile $path -UseBasicParsing @limits
					return $path
				} catch {
					if (-not $pause) { throw "Cannot download $file of release v${version}: $($_.Exception.Message)" }
					Write-Warning "The download failed, trying again in ${pause}s: $($_.Exception.Message)"
				}
				Start-Sleep -Seconds $pause
				$query = "?retry=$pause"
			}
		}
		$expected = if ($version -eq $pinned) {
			$sha512[$platform]
		} else {
			$manifest = Get-Content -Raw -LiteralPath (& $download 'release-manifest.json') | ConvertFrom-Json
			($manifest.artifacts | Where-Object { $_.name -eq "$name.zip" }).sha512
		}
		if (-not $expected) { throw "Release v$version names no $platform archive with its SHA-512" }
		$archive = & $download "$name.zip"
		# Get-FileHash and Expand-Archive are in modules that Windows PowerShell can't load when it
		# inherits the module path of PowerShell 7, as through a program that PowerShell 7 started.
		$hash = [Security.Cryptography.SHA512CryptoServiceProvider]::new().ComputeHash([IO.File]::ReadAllBytes($archive))
		if (([BitConverter]::ToString($hash) -replace '-') -ne $expected) {
			throw "$name.zip does not match its SHA-512, so it was not installed"
		}
		Add-Type -AssemblyName System.IO.Compression.FileSystem
		[IO.Compression.ZipFile]::ExtractToDirectory($archive, $work)

		$directory = if ($env:STOGAS_INSTALL_DIR) { $env:STOGAS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\stogas' }
		$directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($directory)
		[IO.Directory]::CreateDirectory($directory) | Out-Null
		$target = Join-Path $directory 'stogas.exe'
		$new = Join-Path $directory "stogas-$([IO.Path]::GetRandomFileName()).exe"
		try {
			[IO.File]::Copy((Join-Path $work "$name\stogas.exe"), $new)
			# A program that this system can't run replaces none that it can.
			$installed = & $new --version
			if ($LASTEXITCODE -ne 0) { throw "stogas $version does not run on this system" }
			# Windows refuses to overwrite a program while it runs, such as `stogas serve`, and lets it
			# be renamed, so the running one keeps its file until it ends. The next install deletes it.
			$old = "$new.old"
			if ([IO.File]::Exists($target)) { [IO.File]::Move($target, $old) }
			try {
				[IO.File]::Move($new, $target)
			} catch {
				if ([IO.File]::Exists($old)) { [IO.File]::Move($old, $target) }
				throw
			}
		} finally {
			Remove-Item -LiteralPath $new -ErrorAction SilentlyContinue
		}
		Get-ChildItem -LiteralPath $directory -Filter 'stogas-*.exe.old' | Remove-Item -Force -ErrorAction SilentlyContinue
	} finally {
		# A virus scanner may still hold the download open, which is no reason to stop here.
		Remove-Item -Recurse -Force -LiteralPath $work -ErrorAction SilentlyContinue
	}
	Write-Output "Installed $installed in $directory"

	# The user PATH is read and written as the registry holds it. [Environment] would expand entries
	# such as %USERPROFILE%\bin and save the result as plain text, so they would stop following
	# their variables.
	$environment = 'registry::HKEY_CURRENT_USER\Environment'
	$entries = @((Get-Item -LiteralPath $environment).GetValue('Path', '', 'DoNotExpandEnvironmentNames') -split ';' | Where-Object { $_ })
	if ($entries -notcontains $directory) {
		Set-ItemProperty -LiteralPath $environment -Name Path -Type ExpandString -Value (($entries + $directory) -join ';')
		# Setting a variable tells running programs, such as Explorer, to read the environment again.
		$signal = "stogas-install-$([guid]::NewGuid())"
		[Environment]::SetEnvironmentVariable($signal, '1', 'User')
		[Environment]::SetEnvironmentVariable($signal, $null, 'User')
		$env:Path = "$env:Path;$directory"
		Write-Output "Added $directory to your user PATH. Open a new terminal to run stogas."
	}
	$first = (Get-Command stogas -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
	if ($first -and $first -ne $target) { Write-Output "Your PATH finds another stogas first: $first" }
	# The later steps of a GitHub Actions job take their PATH from this file.
	if ($env:GITHUB_PATH) { Add-Content -LiteralPath $env:GITHUB_PATH -Value $directory -Encoding utf8 }
}
