"""Launcher for splunk-mcp-server that fetches the auth header from Key Vault.

Claude Desktop runs this instead of npx mcp-remote directly. This script:
1. Fetches the Splunk auth header from Azure Key Vault
2. Launches mcp-remote with the header injected and --port 0 so each
   instance picks a random free port (avoids callback-port collisions when
   Claude Desktop spawns multiple copies for its shared pool)
"""

import os
import sys
import subprocess

from vault_names import get_mapped_secret, resolve_key_vault_user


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

    auth_header = os.environ.get("AUTH_HEADER", "").strip()

    if not auth_header:
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient

            client = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential())
            auth_header, used = get_mapped_secret(
                client, "AUTH_HEADER", "splunk-auth-header",
            )
            print(f"Loaded Splunk auth header from {used}", file=sys.stderr)

        except Exception as e:
            print(f"Key Vault unavailable ({type(e).__name__}), "
                  "cannot load Splunk credentials", file=sys.stderr)
            sys.exit(1)

    # Windows needs cmd /c to run npx.cmd. Mac and Linux run npx directly.
    npx = ["cmd", "/c", "npx"] if os.name == "nt" else ["npx"]
    sys.exit(subprocess.call(npx + [
        "-y", "mcp-remote@latest",
        "https://es.<your-stack>.splunkcloud.com/en-US/splunkd/__raw/services/mcp",
        "--header", f"Authorization:{auth_header}",
        "--port", "0",
    ]))


if __name__ == "__main__":
    main()
