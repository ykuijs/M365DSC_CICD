# Credentials and Key Vault access

This guide summarizes the credential-storage, pipeline sign-in, and agent-network choices for this repository. For the full deployment procedure, use the [M365DSC whitepaper](https://aka.ms/m365dscwhitepaper), especially its sections on configuring Azure Key Vault, creating workload and DSC certificates, and adding the secrets to Key Vault.

## Keep the two authentication layers separate

The pipeline uses one identity to access Azure and separate app registrations to authenticate Microsoft 365 workloads:

| Purpose | Current approach |
|---|---|
| Azure Pipelines to Azure/Key Vault | An Azure Resource Manager service connection. Prefer workload identity federation (WIF) with an app registration or user-assigned managed identity; it avoids a long-lived client secret for this connection. |
| Microsoft 365 workload authentication | Certificate-based app authentication. The data files supply app IDs and certificate thumbprints; the pipeline retrieves the certificate material from Key Vault. |
| DSC configuration encryption | A separate DSC encryption certificate, also stored and retrieved through Key Vault. |

WIF only changes how the pipeline signs in to Azure. It does not replace the Microsoft 365 workload certificates or DSC encryption certificate.

## Choose a Key Vault and agent network path

The repository's scripts read certificate secrets from Azure Key Vault. Choose the agent and network arrangement that matches your organization's policy:

| Arrangement | Use when | Guidance |
|---|---|---|
| Microsoft-hosted agent with Key Vault public access | Public network access is allowed by policy and you want the simplest hosted-agent setup. | This is the arrangement described by the whitepaper for hosted agents. Public access increases network exposure; still require identity authorization and follow your organization's Key Vault network policy. |
| Microsoft-hosted agent with an enforced Network Security Perimeter (NSP) | Your policy allows a perimeter-protected public endpoint and the NSP can explicitly admit the pipeline's traffic. | Add and test the required NSP inbound rule. This is not a private endpoint; do not assume the trusted-services exception bypasses an enforced perimeter. |
| Self-hosted agent or Managed DevOps Pool with private network access | Key Vault must be reachable only through private networking. | Put the agent in a network path that can reach the vault's private endpoint. The whitepaper discusses self-hosted agents and Managed DevOps Pools; self-hosted agents require ongoing patching, monitoring, and hardening. |

Microsoft-hosted agents do not have one fixed outbound IP. Avoid brittle IP allowlists; if using an NSP or firewall rule, confirm with your Azure network administrator that the selected rule can match the pipeline's actual traffic. A network rule only allows the connection; it does not grant permission to read secrets.

When policy allows it, the straightforward baseline is Microsoft-hosted agents, Key Vault, and a WIF service connection. If policy prohibits a public Key Vault endpoint, use an agent with private network access. Choose an NSP-protected public endpoint only when the network team approves the rule and confirms it can admit the pipeline traffic.

## Configure pipeline sign-in and Key Vault permissions

1. Create an [Azure Resource Manager service connection](https://learn.microsoft.com/azure/devops/pipelines/library/connect-to-azure?view=azure-devops) using WIF where available. Authorize only the pipelines that need it.
2. Set `AzureSubscription` in `Pipelines/variables.yaml` to the service connection's name and `KeyVault` to the vault name.
3. Give the service connection's identity only the required data-plane permission. With Azure RBAC, **Key Vault Secrets User** at the dedicated vault is sufficient for reading secret values. With the legacy access-policy model, grant only the required secret `Get` permission. Azure control-plane access alone does not grant access to secret contents.
4. Run a pipeline containing **Validate Secrets** and confirm the expected certificate secrets and thumbprints validate. Do not print secret values or put them in logs or artifacts. A `ForbiddenByNsp` error points to the network rule or perimeter association; an authorization error points to Key Vault permissions.

See Microsoft's guidance for [Key Vault network security](https://learn.microsoft.com/azure/key-vault/general/network-security), [Network Security Perimeter](https://learn.microsoft.com/azure/private-link/network-security-perimeter-concepts), and [Key Vault RBAC](https://learn.microsoft.com/azure/key-vault/general/rbac-guide).

## Other credential options

- **Azure DevOps secret variables and secure files:** Azure DevOps provides these features, but this repository's certificate-validation and download scripts read from Key Vault. They do not currently retrieve certificates from secure files or secret variables. Don't assume that storing a value securely in Azure DevOps makes it usable by these pipelines; supporting another store requires a separately implemented and tested code path.
- **Access tokens instead of certificates:** this repository's configuration-generation path passes application IDs and certificate thumbprints; it does not inject access tokens. Although token-based authentication may be available to some Microsoft365DSC resources, it is not a supported credential mode in these pipeline scripts.

## Recommendations and cautions

- Prefer WIF over a long-lived client secret for the pipeline's Azure service connection.
- Prefer Key Vault for the workload and DSC certificate material. Follow the whitepaper's certificate-creation guidance; it recommends self-signed certificates for test environments only and organization-issued certificates for production.
- Never commit private keys, client secrets, access tokens, or webhook URLs to either repository. Keep access narrowly scoped and use the read-only validation step before any deployment.
- Optional package-feed and notification credentials are separate from Azure sign-in. `PATToken`, `MailAppSecret`, and `TeamsWebhook` are currently declared as pipeline string parameters; this guide does not make them secret-safe. Do not put their values in committed YAML or pass them as plaintext parameters. Configure secure handling separately before using a private feed or enabling notifications.
