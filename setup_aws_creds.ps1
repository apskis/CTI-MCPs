<#
.SYNOPSIS
  Sets temporary AWS credentials from Okta-federated console access.

.DESCRIPTION
  1. Opens the AWS credentials page in your browser.
  2. Prompts you to paste the three credential values.
  3. Writes them to ~/.aws/credentials under a profile.
  4. Sets environment variables for the current session.

  Run this whenever your temporary credentials expire (typically every 1-12 hours).

.EXAMPLE
  .\setup_aws_creds.ps1
  .\setup_aws_creds.ps1 -Profile cybersec -Region us-west-2
#>
param(
    [string]$Profile = "cybersec",
    [string]$Region  = "us-east-1"
)

$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "=== AWS Temporary Credentials Setup ===" -ForegroundColor Cyan
Write-Host ""
Write-Host "Step 1: Open CloudShell in the AWS Console."
Write-Host "        Run: aws configure export-credentials --format env"
Write-Host "        Copy the three values below."
Write-Host ""

$accessKey    = Read-Host "AWS_ACCESS_KEY_ID"
$secretKey    = Read-Host "AWS_SECRET_ACCESS_KEY"
$sessionToken = Read-Host "AWS_SESSION_TOKEN"

if (-not $accessKey -or -not $secretKey -or -not $sessionToken) {
    Write-Host "ERROR: All three values are required." -ForegroundColor Red
    exit 1
}

# Write to ~/.aws/credentials
$awsDir = "$env:USERPROFILE\.aws"
if (-not (Test-Path $awsDir)) {
    New-Item -ItemType Directory -Path $awsDir | Out-Null
}

$credFile = "$awsDir\credentials"
$profileBlock = @"
[$Profile]
aws_access_key_id = $accessKey
aws_secret_access_key = $secretKey
aws_session_token = $sessionToken
"@

if (Test-Path $credFile) {
    $content = Get-Content $credFile -Raw
    if ($content -match "(?ms)\[$([regex]::Escape($Profile))\].*?(?=\[|$)") {
        $content = $content -replace "(?ms)\[$([regex]::Escape($Profile))\].*?(?=\[|$)", ""
        $content = $content.TrimEnd()
    }
    if ($content) {
        $profileBlock = "$content`n`n$profileBlock"
    }
}

Set-Content -Path $credFile -Value $profileBlock -Encoding ASCII

# Set environment variables for the current session
$env:AWS_ACCESS_KEY_ID     = $accessKey
$env:AWS_SECRET_ACCESS_KEY = $secretKey
$env:AWS_SESSION_TOKEN     = $sessionToken
$env:AWS_REGION            = $Region
$env:AWS_PROFILE           = $Profile

Write-Host ""
Write-Host "Credentials saved:" -ForegroundColor Green
Write-Host "  Profile:     $Profile"
Write-Host "  Region:      $Region"
Write-Host "  Creds file:  $credFile"
Write-Host "  Env vars:    set for this session"
Write-Host ""

# Verify
Write-Host "Verifying..." -ForegroundColor Yellow
try {
    $identity = aws sts get-caller-identity --output json 2>&1 | ConvertFrom-Json
    Write-Host "  Account:  $($identity.Account)" -ForegroundColor Green
    Write-Host "  Role:     $($identity.Arn)" -ForegroundColor Green
    Write-Host ""
    Write-Host "AWS credentials are working. You can now use Bedrock." -ForegroundColor Green
} catch {
    Write-Host "  Verification failed: $_" -ForegroundColor Red
    Write-Host "  Credentials were saved but may be invalid. Try again." -ForegroundColor Red
}
