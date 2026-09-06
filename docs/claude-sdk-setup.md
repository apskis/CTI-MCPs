# Claude SDK Setup — Cursor Walkthrough

You are helping me set up the Claude SDK in a Python project. Walk me through
this step by step. Run commands for me, check the output, and move to the next
step only when the current one succeeds. If something fails, help me fix it
before continuing.

## Context about my environment

- **OS:** Windows 10/11, PowerShell
- **Python:** 3.11+ managed with [uv](https://docs.astral.sh/uv/)
- **Auth:** I use SSO to log in to my company's enterprise Claude (no API keys)
- **Existing project:** I may already have a `pyproject.toml` — add dependencies
  to it rather than creating a new one
- **MCP servers:** Some of my projects use FastMCP servers that Claude Desktop
  already talks to. I may want the Agent SDK to use those same servers.

## What we're setting up (in this order)

There are two ways to use Claude programmatically. **Always set up the Agent SDK
first.** Only move to Bedrock after the Agent SDK is confirmed working.

### 1. Claude Agent SDK (primary)

The Agent SDK (`claude-agent-sdk`) lets me build Python agents that use Claude
with full tool use, MCP server access, and multi-step reasoning. It authenticates
through my existing SSO login via the Claude CLI — no API keys needed.

### 2. AWS Bedrock (secondary)

The Anthropic Python SDK (`anthropic[bedrock]`) gives direct Messages API access
to Claude through our AWS account. Useful for batch processing, simpler
prompt/response workloads, or when AWS billing and compliance controls are
required. It does **not** support the agent loop or MCP servers natively.

---

## Part 1: Claude Agent SDK

Walk me through these steps one at a time. Verify each step before moving on.

### Step 1 — Check if the Claude CLI is installed

Run `claude --version` in my terminal. If it's not found, install it:

```powershell
winget install --id Anthropic.ClaudeCode
```

Then verify again with `claude --version`.

### Step 2 — Log in with SSO

Test that auth works by running:

```powershell
claude --print "say OK"
```

If Claude responds, SSO is working. If it prompts to log in, run `claude login`
and authenticate in the browser window that opens.

### Step 3 — Add the Agent SDK to my project

Run this in the project root:

```powershell
uv add claude-agent-sdk
```

Verify it was added to `pyproject.toml`.

### Step 4 — Create and run a test script

Create a file called `test_sdk.py` with this content:

```python
import asyncio
import sys
import io
from claude_agent_sdk import query, ClaudeAgentOptions, AssistantMessage, TextBlock

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


async def main():
    async for message in query(
        prompt="Say hello and confirm which model you are. Do not use emoji.",
        options=ClaudeAgentOptions(),
    ):
        if isinstance(message, AssistantMessage):
            for block in message.content:
                if isinstance(block, TextBlock):
                    print(block.text)


asyncio.run(main())
```

Important notes about the Agent SDK API:
- `query()` returns an `AsyncIterator`, not an awaitable — use `async for`, not `await`
- Use `ClaudeAgentOptions()` for the options parameter, not a plain dict
- **Never hardcode a model name.** Always omit it so the CLI uses the latest
  model available on the enterprise plan. Anthropic retires models aggressively
  (Sonnet 4 was retired June 2026) and hardcoded IDs will break without warning.
  Omitting the model also means you automatically get upgrades (e.g. Opus 5)
  as they become available.
- Windows consoles use cp1252 encoding by default. Claude's responses often
  contain emoji which will crash `print()`. Always wrap stdout with UTF-8 or
  use `errors="replace"`.

Run it with `uv run test_sdk.py`. If Claude responds, the SDK and SSO auth are
working. If it fails, help me debug before continuing.

### Step 5 — Test with an MCP server (if applicable)

If this project has MCP servers, create a test that connects to one. The MCP
server config follows this pattern:

```python
options = ClaudeAgentOptions(
    mcp_servers=[
        {
            "type": "stdio",
            "command": "uv",
            "args": ["run", "--directory", "<project-path>", "<server>.py"],
            "env": {"KEY_VAULT_URL": "https://<vault>.vault.azure.net/"},
        },
    ],
)
```

Look at `claude_desktop_config.reference.json` (if it exists in the project) to
find the server definitions. Adapt one into a test script that asks the agent what
tools it has available.

### Step 6 — Clean up

Delete `test_sdk.py` after confirming everything works. The test was just for
verification.

---

## Part 2: AWS Bedrock

Only start this after Part 1 is fully working.

### Step 1 — Add the Bedrock dependency

```powershell
uv add "anthropic[bedrock]"
```

Verify it was added to `pyproject.toml`.

### Step 2 — Install the AWS CLI (if not present)

Run `aws --version`. If not found, install it. This requires an admin PowerShell:

```powershell
# Run in an ELEVATED (admin) PowerShell
winget install --id Amazon.AWSCLI
```

Close and reopen the terminal after installing so the PATH update takes effect.

### Step 3 — Configure AWS credentials

Your company uses **Okta federation** to access AWS (not AWS Identity Center).
This means `aws configure sso` won't work. Ask your cloud/platform team:

> "I need programmatic AWS access (CLI and Python SDK) for Bedrock. We federate
> through Okta — do we have saml2aws, aws-okta, or another tool for getting
> temporary CLI credentials? Or can I get an IAM access key?"

Depending on the answer:

- **saml2aws / aws-okta:** Install the tool they name, run its `login` command,
  and it will write temporary credentials to `~/.aws/credentials`. Those
  credentials expire (usually 1-12 hours) and need periodic refresh.
- **IAM access keys:** Set them as environment variables:
  ```powershell
  $env:AWS_ACCESS_KEY_ID = "..."
  $env:AWS_SECRET_ACCESS_KEY = "..."
  $env:AWS_REGION = "us-east-1"
  ```
- **AWS Identity Center URL:** Run `aws configure sso` with the URL they give
  you, then `aws sso login --profile <profile>`.

Verify credentials work:

```powershell
aws sts get-caller-identity
```

### Step 4 — Create and run a test script

Create a file called `test_bedrock.py`:

```python
from anthropic import AnthropicBedrock

client = AnthropicBedrock(
    aws_region="us-east-1",
)

message = client.messages.create(
    model="anthropic.claude-sonnet-4-20250514-v1:0",
    max_tokens=1024,
    messages=[{"role": "user", "content": "Hello from Bedrock!"}],
)

print(message.content[0].text)
```

Ask me which AWS region and model ID to use before running — don't assume
defaults. Note: Bedrock model IDs differ from direct API model names. Check the
AWS Bedrock console for available models in my region.

Run it with `uv run test_bedrock.py`. If Claude responds, Bedrock is working.

### Step 5 — Clean up

Delete `test_bedrock.py` after confirming everything works.

---

## Bedrock model IDs (reference)

Bedrock uses different model identifiers than the direct API:

| Model | Bedrock model ID |
|---|---|
| Claude Sonnet 4 | `anthropic.claude-sonnet-4-20250514-v1:0` |
| Claude Haiku 3.5 | `anthropic.claude-3-5-haiku-20241022-v1:0` |
| Claude Opus 4 | `anthropic.claude-opus-4-20250514-v1:0` |

These IDs change as models are released and retired. Always check the AWS Bedrock
console for current availability.

---

## Troubleshooting

If any step fails, check these common issues:

| Error | Cause | Fix |
|---|---|---|
| `claude: command not found` | CLI not installed or not on PATH | Install with `winget install --id Anthropic.ClaudeCode`, restart terminal |
| SSO login fails or times out | VPN not connected, or SSO provider unreachable | Connect VPN, retry `claude login` |
| `model not available` | Model retired or enterprise plan restricts access | Never hardcode model names — omit model from `ClaudeAgentOptions()` to always use the latest |
| `UnicodeEncodeError` on print | Windows cp1252 can't encode emoji | Wrap stdout: `sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")` |
| AWS CLI install fails | Needs admin privileges | Run `winget install` in an elevated PowerShell |
| Bedrock `AccessDeniedException` | IAM principal lacks `bedrock:InvokeModel` | Request permission from AWS admin, enable model in Bedrock console |
| Bedrock `ResourceNotFoundException` | Wrong model ID or model not in region | Verify model ID and region in AWS Bedrock console |
