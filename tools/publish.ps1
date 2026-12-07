# B-2FA
# © Benoit Saint-Moulin - 2026
# Version du fichier : 1.0.2
# Fonction du fichier : Maintainer script that pushes the changed sources to GitHub main as one commit, checks the result before moving main, and can make the release.

<#
.SYNOPSIS
  Publish the local sources to github.com/bsm3d/B-2FA (main), and optionally the release of the version in src\version.h.

.DESCRIPTION
  No local git repository is needed: the script talks to the GitHub git data API through gh.
  It compares every local source file with the published tree (git blob hashes), uploads what changed, builds the new
  tree, then reads that tree back from GitHub and checks it path by path against the local files. main is moved only
  when the two match exactly, and never with force.

.PARAMETER Message
  The commit message.
.PARAMETER DryRun
  Only list what would change. Nothing is written on GitHub.
.PARAMETER Release
  After the push, create the release v<version> with the Setup and the portable zip from <distributions>\B-2FA.
.PARAMETER NotesFile
  The release notes (Markdown). Required with -Release.
#>
param([Parameter(Mandatory)][string]$Message, [switch]$DryRun, [switch]$Release, [string]$NotesFile)

$ErrorActionPreference = 'Stop'
$repo = 'repos/bsm3d/B-2FA'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root 'build\publish'

# what belongs in the repository: the published files plus anything new in these places
# (keep in step with .gitignore: no build output, no logo pack, no user data)
$folders = @('src', 'tests', 'res', 'packaging', 'tools', 'docs')
$rootFiles = @('README.md', 'LICENSE', 'CMakeLists.txt', '.gitignore')

# ---------------------------------------------------------------------------
# gh with a JSON body from a file: base64 blobs do not fit on a Windows command line
function call_api([string]$method, [string]$path, $body, [string]$jq) {
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $f = Join-Path $work 'body.json'
    [IO.File]::WriteAllText($f, ($body | ConvertTo-Json -Depth 6 -Compress))
    $out = gh api -X $method "$repo/$path" --input $f --jq $jq
    if ($LASTEXITCODE -ne 0) { throw "GitHub refused $method $path" }
    return [string]$out
}

# ---------------------------------------------------------------------------
# path -> blob sha of a GitHub tree. Fix erreur = every value goes through [string]: PowerShell 5.1 strings read from
# files or commands carry hidden properties, and ConvertTo-Json once sent them to GitHub as file names.
function remote_tree([string]$tree) {
    $map = @{}
    $json = gh api "$repo/git/trees/${tree}?recursive=1"
    if ($LASTEXITCODE -ne 0) { throw "cannot read tree $tree" }
    $t = ($json -join "`n") | ConvertFrom-Json
    if ($t.truncated) { throw "tree $tree is too large to be read in one answer" }
    foreach ($e in $t.tree) { if ($e.type -eq 'blob') { $map[[string]$e.path] = [string]$e.sha } }
    return $map
}

# ---------------------------------------------------------------------------
function local_files {
    $map = @{}
    $paths = @()
    foreach ($f in $rootFiles) { if (Test-Path -LiteralPath (Join-Path $root $f) -PathType Leaf) { $paths += $f } }
    foreach ($d in $folders) {
        Get-ChildItem -LiteralPath (Join-Path $root $d) -Recurse -File | ForEach-Object {
            $paths += ($_.FullName.Substring($root.Length + 1) -replace '\\', '/')
        }
    }
    foreach ($p in $paths) {
        $p = [string]$p
        # a name GitHub would take literally must look like a plain relative path
        if ($p -notmatch '^[A-Za-z0-9._/ -]+$' -or $p -match '(^|/)\.\.?(/|$)') { throw "refusing an odd file name: $p" }
        $h = git hash-object --no-filters -- (Join-Path $root $p)
        if ($LASTEXITCODE -ne 0) { throw "git hash-object failed on $p" }
        $map[$p] = [string]$h
    }
    return $map
}

# ---------------------------------------------------------------------------
# both directions: a missing, extra or different file is a difference
function tree_differences($expected, $actual) {
    $diff = @()
    foreach ($p in $expected.Keys) {
        if (-not $actual.ContainsKey($p)) { $diff += "missing on GitHub: $p" }
        elseif ($actual[$p] -ne $expected[$p]) { $diff += "different on GitHub: $p" }
    }
    foreach ($p in $actual.Keys) { if (-not $expected.ContainsKey($p)) { $diff += "extra on GitHub: $p" } }
    return ,$diff
}

# ---- what changed ---------------------------------------------------------------
$head = gh api "$repo/commits/main" --jq '.sha + \" \" + .commit.tree.sha'
if ($LASTEXITCODE -ne 0) { throw 'cannot read main' }
$parent, $baseTree = ([string]$head).Split(' ')
$remote = remote_tree $baseTree
$local = local_files
$upload = @($local.Keys | Where-Object { -not $remote.ContainsKey($_) -or $remote[$_] -ne $local[$_] } | Sort-Object)
$gone = @($remote.Keys | Where-Object { -not $local.ContainsKey($_) } | Sort-Object)
Write-Host ("main {0}: {1} files, {2} to upload, {3} to delete" -f $parent.Substring(0, 7), $remote.Count, $upload.Count, $gone.Count)
$upload | ForEach-Object { Write-Host "  + $_" }
$gone | ForEach-Object { Write-Host "  - $_" }
if ($DryRun) { return }
if ($Release -and -not ($NotesFile -and (Test-Path -LiteralPath $NotesFile))) { throw 'Release needs -NotesFile' }

# ---- push ----------------------------------------------------------------------
if ($upload.Count -or $gone.Count) {
    $entries = @()
    foreach ($p in $upload) {
        $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $root $p)))
        $sha = call_api 'POST' 'git/blobs' @{ content = $b64; encoding = 'base64' } '.sha'
        if ($sha -ne $local[$p]) { throw "GitHub stored $p with another hash" }
        $entries += @{ path = [string]$p; mode = '100644'; type = 'blob'; sha = $sha }
    }
    foreach ($p in $gone) { $entries += @{ path = [string]$p; mode = '100644'; type = 'blob'; sha = $null } }
    $tree = call_api 'POST' 'git/trees' @{ base_tree = $baseTree; tree = $entries } '.sha'

    # the check that was missing on 2026-12-07: read the new tree back and compare it with the local files
    # before anything points to it
    $diff = tree_differences $local (remote_tree $tree)
    if ($diff.Count) {
        $diff | ForEach-Object { Write-Host "  $_" }
        throw "the new tree $tree does not match the local files: main was NOT moved"
    }
    Write-Host ("tree {0} checked: {1} files, all identical to the local ones" -f $tree.Substring(0, 7), $local.Count)

    $commit = call_api 'POST' 'git/commits' @{ message = $Message; tree = $tree; parents = @($parent) } '.sha'
    $check = gh api "$repo/git/commits/$commit" --jq '.tree.sha + \" \" + .parents[0].sha'
    if ([string]$check -ne "$tree $parent") { throw "commit $commit is not built as asked: main was NOT moved" }
    $moved = call_api 'PATCH' 'git/refs/heads/main' @{ sha = $commit; force = $false } '.object.sha'
    if ($moved -ne $commit) { throw "main points to $moved, not to $commit" }
    Write-Host "main = $commit"
} else {
    Write-Host 'Nothing to push: main already holds the local sources.'
}

# ---- release ------------------------------------------------------------------------
if (-not $Release) { return }
$version = (Select-String -Path (Join-Path $root 'src\version.h') -Pattern 'kVersionA = "([0-9.]+)"').Matches[0].Groups[1].Value
$shared = Join-Path (Split-Path -Parent (Split-Path -Parent $root)) 'distributions'
$distRoot = if ($env:BSM_DISTRIBUTIONS) { $env:BSM_DISTRIBUTIONS } elseif (Test-Path -LiteralPath $shared -PathType Container) { $shared } else { Join-Path $root 'out' }
$assets = @('Setup.exe', 'portable.zip') | ForEach-Object { Join-Path $distRoot "B-2FA\B-2FA-$version-$_" }
foreach ($a in $assets) { if (-not (Test-Path -LiteralPath $a)) { throw "missing $a (run tools\build.ps1)" } }
$target = gh api "$repo/commits/main" --jq '.sha'
gh release create "v$version" -R bsm3d/B-2FA --target ([string]$target) --title "B-2FA $version" --notes-file $NotesFile @assets
if ($LASTEXITCODE -ne 0) { throw 'release failed' }
# GitHub computes a SHA-256 of every asset: it must be the one of the local file
$digests = gh api "$repo/releases/tags/v$version" --jq '.assets[] | .name + \" \" + .digest'
foreach ($a in $assets) {
    $name = Split-Path -Leaf $a
    $want = "$name sha256:" + (Get-FileHash -LiteralPath $a -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not ($digests | Where-Object { [string]$_ -eq $want })) { throw "the uploaded $name differs from the local file" }
}
Write-Host "release v$version published, assets checked"
