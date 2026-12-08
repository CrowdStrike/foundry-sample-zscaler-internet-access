# Foundry Sample Zscaler Internet Access

Organizations need effective integration between their threat intelligence and web security infrastructure to proactively block malicious URLs before they can cause harm. The Zscaler Internet Access sample Foundry app automates this critical security workflow by bridging CrowdStrike's threat intelligence with Zscaler's inline blocking capabilities.

This application helps security teams:

* Automatically identify high-confidence malicious URLs from CrowdStrike Falcon Intelligence.
* Verify URL categorization status in Zscaler Internet Access.
* Push uncategorized or unknown malicious URLs to custom ZIA URL categories for immediate blocking.
* Maintain continuous protection through automated, scheduled workflows.

This app illustrates the following functionality amongst other components:
* Pull high-confidence malicious URL indicators from CrowdStrike Falcon Intelligence.
* Perform URL lookups against Zscaler's categorization database.
* Automatically push malicious URLs to a custom Zscaler URL category for inline blocking.

## Foundry capabilities used

* **API Integration.** Used to connect to Zscaler Internet Access (ZIA) Cloud Service API.
* **Functions.** Five custom Python functions handle:
    * Controlling workflow iteration logic
    * Retrieving ZIA URL category details
    * Pulling high-confidence malicious URLs from Falcon Intelligence and looking up URLs in Zscaler's categorization database
    * Extracting uncategorized/unknown URLs for blocking
    * Push IOCs to Zscaler Internet Access (ZIA)
* **Workflow templates.** Orchestrates the automated process of pulling high-confidence malicious URLs from Falcon Intelligence, looking them up in Zscaler to check categorization, filtering uncategorized/unknown URLs, and pushing them to a custom ZIA URL category for inline blocking.

## Prerequisites

* **Falcon Foundry, Falcon Insight, Falcon Next-Gen SIEM, or Charlotte Agentic SOAR.** Any one of these [lets you install Falcon Foundry apps](https://docs.crowdstrike.com/access?ft:originId=y3b1305d). The base [execution entitlement tier](https://docs.crowdstrike.com/access?ft:originId=oe5fed33) includes 10,000 action executions a month.
* **Falcon Intelligence.** The app pulls its high-confidence malicious URLs from Falcon Intelligence indicators.
* **Falcon Next-Gen SIEM.** The workflow writes a summary record to Falcon LogScale on each iteration, which you search from Falcon Next-Gen SIEM.
* **Zscaler Internet Access.** You need ZIA Cloud Service API credentials (host, client ID, client secret, and token URL) to enter at install time, and a custom URL category for the blocked URLs. See [Install App Configuration](#install-app-configuration). Falcon must be able to reach your Zscaler cloud's API over HTTPS.
* **Scopes.** The app asks for `falconx-indicators:read` to query Falcon Intelligence indicators, `api-integrations:read` and `api-integrations:write` to call the ZIA API through its integration, `workflow:read` and `workflow:write` for its workflow and actions, and `app-logs:read` and `app-logs:write` for the records the workflow writes to Falcon LogScale.
* **Roles.** Installing needs App User, App Developer, or Falcon Administrator. The app defines no roles of its own, so anyone in your CID can run its workflow once it's installed.

## Add an OAuth scope (if required)

Some identity providers require a scope for the OAuth 2.0 client credentials flow. Microsoft Entra ID is one of them. If yours does, add the scope to the app before you install it, because the install screen only lets you select scopes that are already defined in the app.

1. Go to **Foundry** > **App manager**, open this app, and click **Edit app**.
2. Open the **ZIA Cloud Service API** integration and click **Edit integration**.
3. In **Scopes**, enter the scope your Zscaler configuration requires as a JSON object. The key is the scope that's sent to your identity provider, and the value is a description that you can set to anything. For example:

    ```json
    {
      "<your-scope>": "ZIA API access"
    }
    ```

    For Entra ID, scopes use the format `<application ID URI>/.default` (for example, `api://<application-id>/.default`), where the application ID URI comes from the app registration for your Zscaler API access. It's different for each tenant.

    If **Save API integration** stays disabled after you paste, type and delete a character in **Scopes**, then click outside the box.
4. Save the integration, then deploy and release the app.
5. When you install the app, select the scope in the **Permissions** field.

For Entra ID, the token URL is `https://login.microsoftonline.com/{tenant-id}/oauth2/v2.0/token`. You can find your tenant ID in the Azure Portal under **Microsoft Entra ID** > **Overview**.

## Install App Configuration

When you install this app, you will be prompted for app configuration. Your configuration should look similar to the following.

* (API-Integration) ZIA Cloud Service API credentials:
    * **Host**: Your Zscaler cloud hostname
    * **client_id**: Your Zscaler API clientId
    * **client_secret**: Your Zscaler client secret
    * **token URL**: Your Zscaler cloud OAuth token endpoint URL

![Example](images/apiSettings.png)

* (Workflow) 'Falcon-Zscaler Integration' configuration:
    * **UrlCategoryConfiguredName**: The name of your custom ZIA URL category (e.g., "CrowdStrike Intel - Foundry")
    * **Quantity**: Maximum number of URLs to process. Controls pagination - the  **iterations** function divides this by 100 to process URLs in batches (e.g., quantity of 500 creates 5 batches: offsets values [0, 100, 200, 300, 400])

![Example](images/workflowSetting.png)

> [!TIP]
> The custom URL category name must match exactly (case-sensitive) with the category you created in Zscaler.

The workflow serves as the main execution engine of the application, orchestrates the automated process of pulling high-confidence malicious URLs from Falcon Intelligence, looking them up in Zscaler to check categorization, filtering uncategorized/unknown URLs, and pushing them to a custom ZIA URL category for inline blocking. During each iteration, it writes a summary record to LogScale that can be leveraged to create NG-SIEM dashboards and alerts for monitoring synchronization status.

The records written to Falcon LogScale by the app can be fetched from Falcon Next-Gen SIEM, as shown below.

![Falcon Next-Gen SIEM advanced event search](images/ngsiemSearch.png)

## Usage

After installing the app, go to **Fusion SOAR** > **Workflows** to see the workflow for **Falcon-Zscaler Integration**. You can run it on-demand to immediately sync malicious URLs or schedule it to run automatically.

The source code for this app can be found on GitHub: <https://github.com/CrowdStrike/foundry-sample-zscaler-internet-access>.
