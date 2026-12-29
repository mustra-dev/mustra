# Ask the assistant
<!-- group: Run mustra; order: 66; pages: /assistant -->

The assistant answers questions about your fleet in plain words: what needs attention, which endpoints have a vulnerability, how a deployment went. It uses a model your administrator connected, and the same tools an AI client gets over MCP.

## Turn it on (administrators)

1. **Administration → AI**, then **Add connection**.
2. Pick the provider: Anthropic, OpenAI, Azure OpenAI, Google Gemini, Amazon Bedrock, Google Vertex AI, or an OpenAI-compatible server you run yourself (Ollama, LM Studio, vLLM) or a gateway such as OpenRouter.
3. Enter the model ID (for Azure, the deployment name), the base URL where the provider needs one, and the API key. The key is stored encrypted and never shown again; a self-hosted server may need none.
4. **Test connection**, then tick **Turn the assistant on** and save.
5. Give the people who should use it the **Use the assistant** (`ai.use`) permission in a role.

For **Amazon Bedrock**, enter the AWS region, the model ID (or an inference profile ID or ARN), and an access key: its ID, its secret, and the session token if it is a temporary one. The IAM user or role needs `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream`. The key signs each request and is never sent itself.

For **Google Vertex AI**, enter the location (such as `us-central1` or `global`), the model ID, and paste a service account's whole JSON key file. The service account needs the **Vertex AI User** role. The project is the key's own unless you enter another. A key file that names a token address other than Google's is refused.

Write a Gemini or Claude model as its ID alone, such as `gemini-2.5-pro`, and any other with its publisher in front, as Google's Model Garden shows it: `meta/llama-4-maverick-17b-128e-instruct-maas`, `openai/gpt-oss-120b-maas` or `mistralai/mistral-medium-3`. Some of them must be enabled for the project first, and some are only offered in one location. The assistant needs a model that can call tools.

Neither needs a stored key when mustra itself runs in that cloud, or has workload identity there: tick **Use this server's own identity**. mustra then takes its credentials from where the cloud puts them, and renews them itself:

- **AWS**: the `AWS_ACCESS_KEY_ID` variables, a web identity (`AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN`, as EKS sets them), the credentials of an ECS task or EKS Pod Identity, or the IAM role of the EC2 instance. On EC2, mustra runs in a container, so the instance's metadata hop limit must be 2: `aws ec2 modify-instance-metadata-options --instance-id <id> --http-put-response-hop-limit 2`.
- **Google Cloud**: the service account of the virtual machine, GKE workload or Cloud Run service, or the file that `GOOGLE_APPLICATION_CREDENTIALS` names: a workload identity federation file whose token comes from a file or an address, or a key file. A virtual machine also needs the `cloud-platform` access scope. Enter the project.

Variables and files have to reach the `server` container, for example through a `docker-compose.override.yml`.

Both are called at the provider's own address only, so they take no base URL.

A server on your own network must be on **Network Allowlists**, the same as a webhook. Plain `http://` is accepted only for an allowlisted host.

## What leaves your server

Your questions, and what the assistant's tools read to answer them (hostnames, inventory, vulnerabilities, deployment results), go to the provider of the connection in use, under that provider's terms. To keep everything inside your network, use a self-hosted connection and tick **Only self-hosted connections**: the assistant then uses OpenAI-compatible connections only.

## Ask

Open **Assistant** from the Tools menu, type a question and press Enter. The answer appears as it is written, with each tool call as it happens; a provider that cannot stream shows it all at once. Under each answer, **tool calls** lists what the assistant looked at and with which arguments.

- It reads with **your** permissions. If a tool needs a permission you lack, it says so.
- It can ask to run a playbook, deploy a package or apply patches if you hold the permission for it. That files an approval request, the same as from an AI client: somebody else approves it under **Access → Approvals**, and you cannot approve your own.
- Every tool call is in the audit log under your name, as `ai.tool_call`.
- Under each answer is how many tokens the provider counted for it, over every call it took. A provider that does not say shows nothing.
- You can ask 10 questions a minute. Past that, the answer says how long to wait.
- Closing the page, or starting a new conversation, stops an answer still being written. It is not kept.

## Your conversations

Your conversations are kept on the server and listed beside the chat. Open one to read it or go on with it, and use **Rename** or **Delete** above it. The page says for how long they are kept.

- Only you can open, rename or delete them. An administrator cannot open them in the console or over the API. Like the rest of mustra's data they are in its database and its backups, so somebody who can read those can read them.
- What is kept is what the page shows: your questions, the answers, and which tools were called with which arguments. What the tools read is not kept, except for what the answer repeats.
- If you lose a permission that an answer was read with, its conversation locks. You can still delete it, and it opens again if the permission comes back.
- The last 50 are kept, the least recently used going first. A long conversation loses its oldest questions past 200 messages or 256 KB.
- They are deleted with your account. API tokens keep none.

### How long they are kept (administrators)

**Administration → AI → Keep conversations for (days)** counts from a conversation's last answer. The default is 30 days and the most is 365. **0** keeps none and at once deletes everybody's. A backup made before that still holds them until the backup itself is deleted.

Answers come from a model and can be wrong. Check what matters on the page the answer is about before acting on it.
