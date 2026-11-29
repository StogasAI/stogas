# Install the stogas CLI on Windows:
#
#   irm https://raw.githubusercontent.com/StogasAI/stogas/main/install.ps1 | iex
#
# $env:STOGAS_VERSION installs that release instead of the newest, and $env:STOGAS_INSTALL_DIR
# installs into that directory instead of %LOCALAPPDATA%\Programs\stogas, which this script adds to
# your user PATH. The archive must match the SHA-256 that the release manifest lists for it.
& {
	$ErrorActionPreference = 'Stop'
	$ProgressPreference = 'SilentlyContinue'
	$repository = 'StogasAI/stogas'
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

	$work = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
	New-Item -ItemType Directory -Path $work | Out-Null
	try {
		$version = "$env:STOGAS_VERSION".TrimStart('v')
		if (-not $version) {
			# The newest full release, or before the first one, the newest preview. GitHub's API refuses
			# an address after 60 requests in an hour, which a shared address soon makes, so the release
			# pages answer: the newest full release's manifest, then the feed of tags, newest first. The
			# feed lists a tag before its release is public, and only a public release serves its manifest.
			try {
				Invoke-WebRequest "https://github.com/$repository/releases/latest/download/release-manifest.json" -OutFile (Join-Path $work 'newest.json') -UseBasicParsing
				$version = (Get-Content -Raw (Join-Path $work 'newest.json') | ConvertFrom-Json).version
			} catch {
				Invoke-WebRequest "https://github.com/$repository/releases.atom" -OutFile (Join-Path $work 'releases.atom') -UseBasicParsing
				$tags = [regex]::Matches((Get-Content -Raw (Join-Path $work 'releases.atom')), '<id>tag:github\.com,2008:Repository/\d+/v([0-9A-Za-z.-]+)</id>')
				foreach ($tag in $tags) {
					try {
						Invoke-WebRequest "https://github.com/$repository/releases/download/v$($tag.Groups[1].Value)/release-manifest.json" -OutFile (Join-Path $work 'newest.json') -UseBasicParsing
						$version = $tag.Groups[1].Value
						break
					} catch {
						continue
					}
				}
			}
			if (-not $version) { throw "Cannot find a release of $repository" }
		}
		# The version goes into file names and addresses.
		if ($version -notmatch '^[0-9A-Za-z.-]+$') { throw "$version is not a version, such as 1.2.3" }
		$architecture = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
			'X64' { 'amd64' }
			'Arm64' { 'arm64' }
			default { throw "No release for $_ processors" }
		}
		$name = "stogas-cli-v$version-windows-$architecture"
		$base = "https://github.com/$repository/releases/download/v$version"
		$directory = if ($env:STOGAS_INSTALL_DIR) { $env:STOGAS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\stogas' }
		Invoke-WebRequest "$base/$name.zip" -OutFile (Join-Path $work "$name.zip") -UseBasicParsing
		Invoke-WebRequest "$base/release-manifest.json" -OutFile (Join-Path $work 'release-manifest.json') -UseBasicParsing
		$manifest = Get-Content -Raw (Join-Path $work 'release-manifest.json') | ConvertFrom-Json
		$expected = ($manifest.artifacts | Where-Object { $_.name -eq "$name.zip" }).sha256
		if (-not $expected) { throw "The manifest of release v$version lists no $name.zip" }
		if ((Get-FileHash -Algorithm SHA256 (Join-Path $work "$name.zip")).Hash -ne $expected) {
			throw "$name.zip does not match its SHA-256 in the release manifest"
		}
		Expand-Archive (Join-Path $work "$name.zip") -DestinationPath $work
		New-Item -ItemType Directory -Force -Path $directory | Out-Null
		Copy-Item (Join-Path $work "$name\stogas.exe") (Join-Path $directory 'stogas.exe') -Force
	} finally {
		Remove-Item -Recurse -Force $work
	}
	Write-Output "Installed stogas $version in $directory"

	$path = [Environment]::GetEnvironmentVariable('Path', 'User')
	if (($path -split ';') -notcontains $directory) {
		[Environment]::SetEnvironmentVariable('Path', (@($path, $directory) | Where-Object { $_ }) -join ';', 'User')
		$env:Path = "$env:Path;$directory"
		Write-Output "Added $directory to your user PATH. Open a new terminal to run stogas."
	}
}
