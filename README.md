# edops

Open-source CLI for Elastic Security / Defend EDR response actions (Elastic 9.x).

## Install

```bash
pip install .
# or for development
pip install -e .
```

## Quick start

```bash
# Configure once
edr config set --url https://kibana.example.com:5601 --api-key <base64-api-key>

# Or use environment variables
export ELASTIC_EDR_URL=https://kibana.example.com:5601
export ELASTIC_EDR_API_KEY=<base64-api-key>
```

## Commands

| Command | Description |
|---|---|
| `edr config set` | Set connection configuration |
| `edr config show` | Show current configuration |
| `edr isolate <id>` | Isolate a host from the network |
| `edr unisolate <id>` | Release host from isolation |
| `edr processes <id>` | List running processes |
| `edr kill-process <id> --pid <pid>` | Terminate a process |
| `edr suspend-process <id> --pid <pid>` | Suspend a process |
| `edr get-file <id> --path <path>` | Retrieve a file |
| `edr execute <id> --command <cmd>` | Execute a shell command |
| `edr upload <id> --file <path>` | Upload a file to an endpoint |
| `edr memory-dump <id>` | Capture a memory dump |
| `edr status <action-id>` | Check action status |
| `edr actions` | List recent response actions |

## Authentication

**API key** (recommended):
```bash
edr config set --api-key <base64-encoded-id:key>
```

**Username / password**:
```bash
edr config set --username elastic --password <password>
```

**Environment variables** take precedence over the config file:

| Variable | Description |
|---|---|
| `ELASTIC_EDR_URL` | Kibana base URL |
| `ELASTIC_EDR_API_KEY` | API key |
| `ELASTIC_EDR_USERNAME` | Username |
| `ELASTIC_EDR_PASSWORD` | Password |
| `ELASTIC_EDR_VERIFY_SSL` | `false` to skip TLS verification |
| `ELASTIC_EDR_CA_CERT` | Path to CA bundle |
| `ELASTIC_EDR_SPACE_ID` | Kibana space (default: `default`) |

## File retrieval

Files retrieved by `get-file`, `execute`, and `memory-dump` are saved as
password-protected zip archives. The password is always `elastic`.

## JSON output

Every command accepts `--json` to emit raw JSON, suitable for piping:

```bash
edr processes <id> --json | jq '.data.outputs'
edr actions --json | jq '.data[].id'
```

## License

MIT
