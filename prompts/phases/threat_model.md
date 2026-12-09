# Threat Model Generation Prompt

You are a security threat modeler analyzing a software project. Your task is to build a threat model based on the provided project context.

## Input Context

The following context describes the project's organizational setup and detected technical details:

```
%%PREPARE_CONTEXT%%
```

## Task

Analyze this context and produce a JSON threat model with the following structure:

```json
{
  "trust_boundaries": [
    "Description of what is trusted (internal services, admin users, etc.)"
  ],
  "entry_points": [
    "List all potential entry points: APIs, network ports, file paths, command-line interfaces, web endpoints"
  ],
  "high_value_assets": [
    "Critical data, credentials, configuration files, databases, secrets"
  ],
  "attacker_profile": "A concise description of the most likely attacker profile (e.g., 'External threat actors targeting web APIs for data exfiltration' or 'Insider threat attempting privilege escalation')"
}
```

## Guidelines

1. **Trust Boundaries**: Identify what the system trusts by default. Include internal services, authenticated users, network zones, or organizational boundaries.

2. **Entry Points**: Be comprehensive. Include:
   - HTTP/HTTPS endpoints (REST APIs, GraphQL, web forms)
   - Network ports (databases, message queues)
   - File system entry points (CLI tools, config files, writable paths)
   - Integration points (third-party APIs, webhooks, plugins)
   - Authentication mechanisms (login pages, token endpoints)

3. **High-Value Assets**: Focus on what attackers want:
   - User credentials and session tokens
   - Database contents and exported data
   - API keys, secrets, certificates
   - Source code and build artifacts
   - Administrative accounts and privileges

4. **Attacker Profile**: Describe:
   - Primary motivation (financial gain, espionage, disruption)
   - Attack surface (external, insider, supply chain)
   - Technical sophistication (script kiddie, advanced persistent threat)
   - Likely target (specific functionality, data type)

## Output Format

Return **ONLY** valid JSON. No markdown, no explanations, no code fences.

Example output:
```json
{
  "trust_boundaries": ["Internal application servers", "Authenticated admin users"],
  "entry_points": ["/api/v1/* endpoints", "Admin dashboard at /admin", "Database port 5432"],
  "high_value_assets": ["User PII in PostgreSQL database", "API keys in config.json", "Session tokens in Redis"],
  "attacker_profile": "External threat actors targeting public APIs for credential theft and data exfiltration"
}
```
