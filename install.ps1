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
# The release's build proofs do: GitHub and GitLab each build a release from its tag, and each
# signs a proof of the files that it built. An installed stogas checks both proofs and our signature
# of a full release itself, so every update is checked by the version before it. Otherwise GitHub's
# CLI (gh) checks GitHub's proof and cosign checks GitLab's, where they are installed.
# $env:STOGAS_PROOF = 'require' stops unless every proof of the release was checked, and 'skip'
# leaves the checks out.
& {
	$ErrorActionPreference = 'Stop'
	$ProgressPreference = 'SilentlyContinue'
	$repository = 'StogasAI/stogas'
	[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

	$proof = "$env:STOGAS_PROOF"
	if ($proof -notin @('', 'require', 'skip')) { throw 'STOGAS_PROOF takes require or skip' }
	# Whether a program, such as gh, accepts the arguments. Windows PowerShell stops at a native
	# command's error output while errors stop the script, so the call runs without that.
	$succeeds = {
		param($program)
		if (-not (Get-Command $program -ErrorAction SilentlyContinue)) { return $false }
		$ErrorActionPreference = 'Continue'
		& $program @args *> $null
		$LASTEXITCODE -eq 0
	}
	# GitLab's proofs are in Rekor's second log, which cosign reads from version 3 on.
	$hasCosign = {
		if (-not (Get-Command cosign -ErrorAction SilentlyContinue)) { return $false }
		$ErrorActionPreference = 'Continue'
		((& cosign version 2>$null) -join "`n") -match '(?m)^GitVersion:\s*v?(\d+)\.' -and [int]$Matches[1] -ge 3
	}
	# The stogas that this install replaces, or else the one on the PATH, if it checks releases.
	$checker = {
		foreach ($candidate in @((Join-Path $directory 'stogas.exe'), (Get-Command stogas -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source)) {
			if ($candidate -and (Test-Path $candidate) -and (& $succeeds $candidate verify-release --help)) { return $candidate }
		}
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
		# The release's files, which `stogas verify-release` reads as a directory with nothing else in it.
		$release = Join-Path $work 'release'
		New-Item -ItemType Directory -Path $release | Out-Null
		$archive = Join-Path $release "$name.zip"
		$download = { param($file) Invoke-WebRequest "$base/$file" -OutFile (Join-Path $release $file) -UseBasicParsing }
		& $download "$name.zip"
		& $download 'release-manifest.json'
		$manifest = Get-Content -Raw (Join-Path $release 'release-manifest.json') | ConvertFrom-Json
		$expected = ($manifest.artifacts | Where-Object { $_.name -eq "$name.zip" }).sha256
		if (-not $expected) { throw "The manifest of release v$version lists no $name.zip" }
		if ((Get-FileHash -Algorithm SHA256 $archive).Hash -ne $expected) {
			throw "$name.zip does not match its SHA-256 in the release manifest"
		}
		# A full release carries our signature, GitLab's proof and the test report beside GitHub's
		# proof. A preview has GitHub's proof, and GitLab's only when GitLab built it too.
		$full = $version -notmatch '-'
		$current = if ($full -and $proof -ne 'skip') { & $checker }
		if ($proof -eq 'skip') {
			$checked = 'Its build proofs were not checked.'
		} elseif ($current) {
			foreach ($file in 'github-attestation.jsonl', 'gitlab-attestation.jsonl', 'qualification.json', 'stogas-signature.json') {
				try { & $download $file } catch { throw "Cannot download $file of release v$version" }
			}
			$verified = & {
				$ErrorActionPreference = 'Continue'
				$output = (& $current verify-release $release 2>&1) -join "`n"
				@{ Passed = $LASTEXITCODE -eq 0; Output = $output }
			}
			if (-not $verified.Passed) { throw "$current refused release v${version}: $($verified.Output)" }
			$checked = 'The installed stogas checked the build proofs of GitHub and GitLab and our signature.'
		} else {
			try { & $download 'github-attestation.jsonl' } catch { throw "Cannot download GitHub's build proof of release v$version" }
			$gitlab = $true
			try {
				& $download 'gitlab-attestation.jsonl'
			} catch {
				if ($full) { throw "Cannot download GitLab's build proof of release v$version" }
				$gitlab = $false
			}
			$built = @()
			$unchecked = @()
			# gh and cosign check the proofs against Sigstore's keys, which they fetch themselves, so a
			# replaced release cannot pass. Neither needs a sign-in.
			if (& $succeeds gh attestation verify --help) {
				if (-not (& $succeeds gh attestation verify $archive --bundle (Join-Path $release 'github-attestation.jsonl') --repo $repository --signer-workflow "$repository/.github/workflows/release.yml" --source-ref "refs/tags/v$version" --deny-self-hosted-runners)) {
					throw "$name.zip does not match GitHub's build proof of release v$version"
				}
				$built += 'GitHub'
			} elseif ($proof -eq 'require') {
				throw "Checking GitHub's build proof needs GitHub's CLI (gh) 2.49 or later"
			} else {
				$unchecked += "GitHub's build proof was not checked, which needs GitHub's CLI (gh) 2.49 or later."
			}
			if ($gitlab) {
				if (& $hasCosign) {
					if (-not (& $succeeds cosign verify-blob-attestation $archive --bundle (Join-Path $release 'gitlab-attestation.jsonl') --type https://slsa.dev/provenance/v1 --certificate-oidc-issuer https://gitlab.com --certificate-identity "https://gitlab.com/stogasai/stogas//.gitlab-ci.yml@refs/tags/v$version")) {
						throw "$name.zip does not match GitLab's build proof of release v$version"
					}
					$built += 'GitLab'
				} elseif ($proof -eq 'require') {
					throw "Checking GitLab's build proof needs cosign 3 or later"
				} else {
					$unchecked += "GitLab's build proof was not checked, which needs cosign 3 or later."
				}
			}
			$checked = @(
				if ($built.Count -eq 2) { "GitHub and GitLab each built it from tag v$version." }
				elseif ($built.Count -eq 1) { "$($built[0]) built it from tag v$version." }
			) + $unchecked
		}
		Expand-Archive $archive -DestinationPath $work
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
