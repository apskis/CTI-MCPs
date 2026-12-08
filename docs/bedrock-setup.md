# AWS Bedrock Setup — Cursor Walkthrough

You are helping me set up AWS Bedrock access for Claude in a Python project.
Walk me through this step by step. Run commands for me, check the output, and
move to the next step only when the current one succeeds.

## Context about my environment

- **OS:** Windows 10/11, PowerShell
- **Python:** 3.11+ managed with [uv](https://docs.astral.sh/uv/)
- **AWS auth:** Okta SAML federation (not AWS Identity Center / SSO)
- **AWS account:** `illumina-cybersecurity` (524965227197)
- **IAM role:** `ILMN-Role-AWS-CyberSecurity`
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
> permissions. Can you add those to `ILMN-Role-AWS-CyberSecurity`, and enable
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

### Option B: Set environment variables manually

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
    "UserId": "AROAIWFHV6XARCSMSGDLM:aparker@illumina.com",
    "Account": "524965227197",
    "Arn": "arn:aws:sts::524965227197:assumed-role/ILMN-Role-AWS-CyberSecurity/aparker@illumina.com"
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


## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `aws: command not found` | AWS CLI not installed or not on PATH | Install with `winget install --id Amazon.AWSCLI` (admin), add to PATH |
| `NoCredentials` | No AWS credentials configured | Set env vars from CloudShell export (Step 1) |
| `ExpiredToken` | Temporary credentials expired | Refresh credentials from CloudShell and set env vars again |
| 400: "Retry with inference profile" | Used raw model ID instead of inference profile | Use `us.anthropic.claude-*` prefix, not `anthropic.claude-*` |
| 403: "aws-marketplace permissions" | IAM role lacks marketplace permissions | Ask admin to add `aws-marketplace:ViewSubscriptions` and `aws-marketplace:Subscribe` |
| 403: "AccessDeniedException" | IAM role lacks `bedrock:InvokeModel` | Ask admin to add Bedrock permissions to role |
| 404: "Model marked as Legacy" | Old model disabled | Use a current inference profile ID from `list-inference-profiles` |
| `ConfigParseError` on credentials file | UTF-8 BOM in `~/.aws/credentials` | Recreate the file as ASCII/UTF-8 without BOM |
