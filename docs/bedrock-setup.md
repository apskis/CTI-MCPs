# AWS Bedrock Setup — Cursor Walkthrough

You are helping me set up AWS Bedrock access for Claude in a Python project.
Walk me through this step by step. Run commands for me, check the output, and
move to the next step only when the current one succeeds.

## Context about my environment

- **OS:** Windows 10/11, PowerShell
- **Python:** 3.11+ managed with [uv](https://docs.astral.sh/uv/)
- **AWS auth:** Okta SAML federation (not AWS Identity Center / SSO)
- **AWS account:** `<your-security-account>` (`<account-id>`)
- **IAM role:** `<your-cybersecurity-role>`
- **Region:** `us-east-1`
- **Dependency:** `anthropic[bedrock]` should already be in `pyproject.toml`.
  If not, run `uv add "anthropic[bedrock]"`.

---

## Prerequisites

### AWS CLI

The AWS CLI must be installed and on PATH. Verify with:

```powershell
aws --version
```

If not found, install it (requires admin PowerShell):

```powershell
winget install --id Amazon.AWSCLI
```

If installed but not on PATH, add it for the current session:

```powershell
$env:Path += ";C:\Program Files\Amazon\AWSCLIV2"
```

### Required IAM permissions

The IAM role used for Bedrock must have **all** of the following permissions.
If any are missing, ask your AWS admin to add them.

#### Bedrock model invocation

```json
{
  "Effect": "Allow",
  "Action": [
    "bedrock:InvokeModel",
    "bedrock:InvokeModelWithResponseStream",
    "bedrock:ListFoundationModels",
    "bedrock:ListInferenceProfiles",
    "bedrock:GetFoundationModel"
  ],
  "Resource": "*"
}
```

#### AWS Marketplace (required for newer Bedrock models)

Bedrock now requires marketplace permissions to access Claude models. Without
these, you get a 403 error even if `bedrock:InvokeModel` is allowed.

```json
{
  "Effect": "Allow",
  "Action": [
    "aws-marketplace:ViewSubscriptions",
    "aws-marketplace:Subscribe",
    "aws-marketplace:Unsubscribe"
  ],
  "Resource": "*"
}
```

#### Bedrock model access (one-time console step)

An admin must also enable the Claude models in the Bedrock console:

1. Go to [Bedrock Model Access](https://us-east-1.console.aws.amazon.com/bedrock/home?region=us-east-1#/modelaccess)
2. Click **Manage model access**
3. Enable the Anthropic Claude models your team needs
4. Click **Save changes**

**Ask your AWS admin:**

> "I'm trying to use Claude through Bedrock and getting a 403 saying our role
> needs `aws-marketplace:ViewSubscriptions` and `aws-marketplace:Subscribe`
> permissions. Can you add those to `<your-cybersecurity-role>`, and enable
> Bedrock model access for Claude in the Bedrock console?"

---

## Step 1 — Get temporary AWS credentials

We use Okta SAML federation, so credentials are temporary and must be refreshed
periodically. There are two ways to get them:

### Option A: CloudShell (quick)

1. Log into the AWS Console through Okta
2. Open **CloudShell** (bottom bar of the console, or search "CloudShell")
3. Run:

```bash
aws configure export-credentials --format env
```

4. Copy the output — it contains `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
   and `AWS_SESSION_TOKEN`

### Option B: Credential setup script

Run the helper script in the project root:

```powershell
.\setup_aws_creds.ps1
```

It prompts for the three credential values, writes them to
`~/.aws/credentials`, and sets environment variables for the current session.

Customize the profile and region:

```powershell
.\setup_aws_creds.ps1 -Profile cybersec -Region us-west-2
```

### Option C: Set environment variables manually

```powershell
$env:AWS_ACCESS_KEY_ID     = "paste-value-here"
$env:AWS_SECRET_ACCESS_KEY = "paste-value-here"
$env:AWS_SESSION_TOKEN     = "paste-value-here"
$env:AWS_REGION            = "us-east-1"
```

### Verify credentials

```powershell
aws sts get-caller-identity
```

Expected output:

```json
{
    "UserId": "AROA<ROLE-ID>:<you>@<your-org>.com",
    "Account": "<account-id>",
    "Arn": "arn:aws:sts::<account-id>:assumed-role/<your-cybersecurity-role>/<you>@<your-org>.com"
}
```

---

## Step 2 — List available models

Check which Claude inference profiles are available:

```powershell
aws bedrock list-inference-profiles --query "inferenceProfileSummaries[?contains(inferenceProfileId, 'claude')].[inferenceProfileId,inferenceProfileName,status]" --output table
```

Bedrock requires **inference profile IDs** (prefixed with `us.` or `global.`),
not raw model IDs. For example:

| Model | Inference profile ID |
|---|---|
| Claude Opus 5 | `us.anthropic.claude-opus-5` |
| Claude Sonnet 5 | `us.anthropic.claude-sonnet-5` |
| Claude Sonnet 4.6 | `us.anthropic.claude-sonnet-4-6` |
| Claude Haiku 4.5 | `us.anthropic.claude-haiku-4-5-20251001-v1:0` |

Use inference profile IDs (not raw model IDs like `anthropic.claude-*`) in all
API calls. Raw model IDs return a 400 error.

---

## Step 3 — Test Bedrock access

Create and run a test script. Use environment variables for credentials — do not
hardcode them.

```python
import os
from anthropic import AnthropicBedrock

client = AnthropicBedrock(
    aws_region="us-east-1",
    aws_access_key=os.environ["AWS_ACCESS_KEY_ID"],
    aws_secret_key=os.environ["AWS_SECRET_ACCESS_KEY"],
    aws_session_token=os.environ["AWS_SESSION_TOKEN"],
)

message = client.messages.create(
    model="us.anthropic.claude-sonnet-4-6",  # use an inference profile ID
    max_tokens=1024,
    messages=[{"role": "user", "content": "Hello from Bedrock!"}],
)

for block in message.content:
    if hasattr(block, "text"):
        print(block.text)
```

Run it:

```powershell
uv run test_bedrock.py
```

If you get a 403 with a marketplace permissions error, the IAM permissions above
are missing. If you get a 404, the model isn't enabled in the Bedrock console.

Delete the test script after confirming everything works.

---

## Step 4 — Credential setup script reference

The `setup_aws_creds.ps1` script in the project root automates credential setup
for Okta-federated access. Here's what it does:

1. Prompts for `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
2. Writes them to `~/.aws/credentials` under a named profile (default: `cybersec`)
3. Sets environment variables for the current PowerShell session
4. Runs `aws sts get-caller-identity` to verify

```powershell
<#
.SYNOPSIS
  Sets temporary AWS credentials from Okta-federated console access.

.DESCRIPTION
  1. Prompts you to paste the three credential values.
  2. Writes them to ~/.aws/credentials under a profile.
  3. Sets environment variables for the current session.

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
```

---

## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `aws: command not found` | AWS CLI not installed or not on PATH | Install with `winget install --id Amazon.AWSCLI` (admin), add to PATH |
| `NoCredentials` | No AWS credentials configured | Run `.\setup_aws_creds.ps1` or set env vars |
| `ExpiredToken` | Temporary credentials expired | Re-run `.\setup_aws_creds.ps1` with fresh values from CloudShell |
| 400: "Retry with inference profile" | Used raw model ID instead of inference profile | Use `us.anthropic.claude-*` prefix, not `anthropic.claude-*` |
| 403: "aws-marketplace permissions" | IAM role lacks marketplace permissions | Ask admin to add `aws-marketplace:ViewSubscriptions` and `aws-marketplace:Subscribe` |
| 403: "AccessDeniedException" | IAM role lacks `bedrock:InvokeModel` | Ask admin to add Bedrock permissions to role |
| 404: "Model marked as Legacy" | Old model disabled | Use a current inference profile ID from `list-inference-profiles` |
| `ConfigParseError` on credentials file | UTF-8 BOM in `~/.aws/credentials` | Script uses ASCII encoding to avoid this; delete and recreate if needed |
