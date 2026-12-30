[CmdletBinding()]
param(
    [string]$Image = "k8s-ai-agent:3.1.10",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$DockerArguments
)

$arguments = @(
    "build"
    "--file", (Join-Path $PSScriptRoot "Dockerfile")
    "--tag", $Image
)
$arguments += $DockerArguments
$arguments += $PSScriptRoot

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "docker was not found on PATH. Install or start Docker before building the image."
    exit 127
}

& docker @arguments
exit $LASTEXITCODE
