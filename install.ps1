# Install the stogas CLI on Windows:
#
#   irm https://raw.githubusercontent.com/StogasAI/stogas/main/install.ps1 | iex
#
# $env:STOGAS_VERSION installs that release instead of the newest, and $env:STOGAS_INSTALL_DIR
# installs into that directory instead of %LOCALAPPDATA%\Programs\stogas, which this script adds to
# your user PATH.
#
# The archive must match the SHA-256 that the release manifest lists for it, which catches a
# damaged download. The manifest comes from the release, so it does not show who built the archive.
# The release's build proof does: where GitHub's CLI (gh) is installed, the archive must also be
# one that this repository's release workflow built from the version's tag.
# $env:STOGAS_PROOF = 'require' stops without gh, and 'skip' leaves the check out.
& {
	$ErrorActionPreference = 'Stop'
	$ProgressPreference = 'SilentlyContinue'
	$repository = 'StogasAI/stogas'
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

	$proof = "$env:STOGAS_PROOF"
	if ($proof -notin @('', 'require', 'skip')) { throw 'STOGAS_PROOF takes require or skip' }
	# Whether gh accepts the arguments. Windows PowerShell stops at a native command's error output
	# while errors stop the script, so the call runs without that.
	$gh = {
		if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { return $false }
		$ErrorActionPreference = 'Continue'
		& gh @args *> $null
		$LASTEXITCODE -eq 0
	}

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
		if ($version -notmatch '^[0-9][0-9A-Za-z.-]*$') { throw "$version is not a version, such as 1.2.3" }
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
		$checked = "Its build proof was not checked, which needs GitHub's CLI (gh)."
		if ($proof -eq 'skip') {
			$checked = 'Its build proof was not checked.'
		} elseif (& $gh attestation verify --help) {
			# gh checks the proof against Sigstore's keys, which it fetches itself, so a replaced
			# release cannot pass. It needs no GitHub sign-in.
			Invoke-WebRequest "$base/github-attestation.jsonl" -OutFile (Join-Path $work 'github-attestation.jsonl') -UseBasicParsing
			$proven = & $gh attestation verify (Join-Path $work "$name.zip") --bundle (Join-Path $work 'github-attestation.jsonl') --repo $repository --signer-workflow "$repository/.github/workflows/release.yml" --source-ref "refs/tags/v$version" --deny-self-hosted-runners
			if (-not $proven) { throw "$name.zip does not match the build proof of release v$version" }
			$checked = "The release workflow of $repository built it from tag v$version."
		} elseif ($proof -eq 'require') {
			throw "Checking the build proof needs GitHub's CLI (gh) 2.49 or later"
		}
		Expand-Archive (Join-Path $work "$name.zip") -DestinationPath $work
		New-Item -ItemType Directory -Force -Path $directory | Out-Null
		# Windows refuses to overwrite a program while it runs, such as `stogas serve`, and lets it be
		# renamed, so the running one keeps its file until it ends.
		$target = Join-Path $directory 'stogas.exe'
		$previous = "$target.old"
		Remove-Item $previous -Force -ErrorAction SilentlyContinue
		if (Test-Path $target) { Move-Item $target $previous -Force }
		try {
			Copy-Item (Join-Path $work "$name\stogas.exe") $target
		} catch {
			if (Test-Path $previous) { Move-Item $previous $target -Force }
			throw
		}
		Remove-Item $previous -Force -ErrorAction SilentlyContinue
	} finally {
		Remove-Item -Recurse -Force $work
	}
	Write-Output "Installed stogas $version in $directory"
	Write-Output $checked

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
}
