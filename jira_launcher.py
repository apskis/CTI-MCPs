"""Launcher for mcp-atlassian that fetches the Jira PAT from Key Vault.

Claude Desktop runs this instead of mcp-atlassian directly. This script:
1. Fetches JIRA_PERSONAL_TOKEN from Azure Key Vault (personal name first)
2. Sets non-secret Jira Data Center env vars
3. Launches mcp-atlassian (via uvx) with those vars in the environment
"""

import os
import sys
import subprocess

from vault_names import get_mapped_secret, resolve_key_vault_user

MCP_ATLASSIAN_VERSION = "0.24.8"


def main():
    vault_url = os.environ.get("KEY_VAULT_URL", "").strip()
    if not vault_url:
        print("KEY_VAULT_URL not set, cannot fetch credentials", file=sys.stderr)
        sys.exit(1)

    user, user_err = resolve_key_vault_user()
    if user_err:
        print(user_err, file=sys.stderr)
    elif user:
        print(f"key vault user: {user}", file=sys.stderr)

    # Non-secret Illumina Jira Data Center defaults (env can override).
    os.environ.setdefault("JIRA_URL", "https://jira.illumina.com")
    os.environ.setdefault("JIRA_SSL_VERIFY", "true")
    os.environ.setdefault("JIRA_PROJECTS_FILTER", "ESEC")
    os.environ.setdefault("READ_ONLY_MODE", "false")

    if not os.environ.get("JIRA_PERSONAL_TOKEN", "").strip():
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient
            from azure.core.exceptions import ResourceNotFoundError

            client = SecretClient(
                vault_url=vault_url, credential=DefaultAzureCredential()
            )
            try:
                val, used = get_mapped_secret(
                    client, "JIRA_PERSONAL_TOKEN", "jira-personal-token",
                )
                if val:
                    os.environ["JIRA_PERSONAL_TOKEN"] = val
                    print(
                        f"Loaded JIRA_PERSONAL_TOKEN from {used}",
                        file=sys.stderr,
                    )
            except ResourceNotFoundError:
                print(
                    "Secret jira-personal-token not found in vault "
                    "(tried personal name first when KEY_VAULT_USER is set)",
                    file=sys.stderr,
                )
            except Exception as e:
                print(
                    f"Cannot read jira-personal-token: {e}",
                    file=sys.stderr,
                )

        except Exception as e:
            print(
                f"Key Vault unavailable ({type(e).__name__}), "
                "falling back to environment",
                file=sys.stderr,
            )

    if not os.environ.get("JIRA_PERSONAL_TOKEN", "").strip():
        print("JIRA_PERSONAL_TOKEN not available; aborting", file=sys.stderr)
        sys.exit(1)

    # Launch pinned mcp-atlassian via uvx (same pattern as falcon_launcher).
    sys.exit(subprocess.call(
        ["uvx", f"mcp-atlassian=={MCP_ATLASSIAN_VERSION}"]
    ))


if __name__ == "__main__":
    main()
