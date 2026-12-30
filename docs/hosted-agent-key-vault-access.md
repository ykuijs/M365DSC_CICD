# Azure Pipelines access to Azure Key Vault

This guide supplements the [M365DSC whitepaper](https://aka.ms/m365dscwhitepaper). It covers the Azure sign-in and network access used by the CICD pipelines; it does not replace the full solution setup.

The pipelines use the `AzureSubscription` service connection parameter for Azure PowerShell tasks and the `KeyVault` parameter to select the vault. The Build pipeline validates certificate secrets, and deployment and compliance pipelines retrieve secrets from Key Vault.

## 1. Configure pipeline sign-in without a client secret

Create an [Azure Resource Manager service connection](https://learn.microsoft.com/azure/devops/pipelines/library/connect-to-azure?view=azure-devops) in Azure DevOps using workload identity federation (WIF). WIF can use a Microsoft Entra application or a user-assigned managed identity and avoids a long-lived client secret for the pipeline's Azure sign-in.

Authorize only the pipelines that need the connection. Set `AzureSubscription` in `Pipelines/variables.yaml` to the service connection's name.

## 2. Grant only the required Key Vault permission

The service connection's identity needs permission to read the secrets used by the pipelines:

- With Azure RBAC, assign **Key Vault Secrets User** at the scope of the dedicated vault.
- If the vault uses the legacy access-policy model, grant only the secret `Get` permission required by the pipeline scripts.

Azure control-plane access to the vault does not by itself grant access to secret values. Avoid broad subscription-level roles when vault-scoped data access is sufficient.

## 3. Allow the pipeline's network path through a Network Security Perimeter

When a Key Vault is associated with a Network Security Perimeter (NSP) in enforced mode, configure an explicit NSP inbound access rule that allows the pipeline's requests using network or identity attributes supported by the deployment. Associate the vault with the intended perimeter profile and verify the rule against the actual pipeline connection.

NSP network access and Key Vault permissions are separate controls: an inbound rule does not grant permission to read secrets, and a Key Vault role assignment does not bypass the perimeter. Do not rely on the Key Vault trusted-services exception to bypass an enforced NSP. Microsoft-hosted agents do not have a single fixed outbound IP; avoid broad or brittle IP allowlists. Follow your Azure network administrator's policy for selecting an appropriate NSP rule.

See Microsoft's guides for [Key Vault network security](https://learn.microsoft.com/azure/key-vault/general/network-security), [Network Security Perimeter](https://learn.microsoft.com/azure/private-link/network-security-perimeter-concepts), and [Key Vault RBAC](https://learn.microsoft.com/azure/key-vault/general/rbac-guide).

## 4. Validate access safely

Set `KeyVault` in `Pipelines/variables.yaml` to the intended vault. Run a pipeline that contains the **Validate Secrets** task and verify that it can read the expected certificate secrets and validate their thumbprints. Do not print secret values or add them to pipeline logs or artifacts. A `ForbiddenByNsp` response indicates a network rule or perimeter association issue; a Key Vault authorization error indicates a permission issue.

## What WIF does not replace

WIF removes the need for a stored client secret for the pipeline's Azure service connection. It does not replace the Microsoft 365 workload app certificates or the DSC encryption certificate used by the solution. Keep their certificate material in Key Vault, not in Git or pipeline artifacts.

Optional email and Teams notification values are separate from Azure service-connection sign-in. This guide does not configure those values; do not put notification secrets or webhook URLs in committed YAML.
