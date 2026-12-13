# widar MCP server

widar for your AI client. Check a file or a URL for widar marks and C2PA credentials with no key at all. With a key, or a member's sign-in, every action and read your workspace may take is a tool: set up a system, mark and sign its outputs, get certificates, publish a verify page, keep your evidence. The documentation is there too, with no key.

## Connect

Hosted at `https://widar.com/mcp` over Streamable HTTP.

- **With no account.** Add `https://widar.com/mcp/public` to your client. The public checks, signing up and the docs work at once.
- **Sign in as yourself.** In a chat app's connector settings, or any client that signs in by OAuth, add `https://widar.com/mcp`. You sign in to widar in the browser, choose the workspace and say yes; every tool then acts as you, with your role there, members-only actions included. Disconnect it any time in the console, under Account.
- **With a key.** Your client sends your key on its own connection, and the server keeps none:

```json
{
  "mcpServers": {
    "widar": {
      "url": "https://widar.com/mcp",
      "headers": { "Authorization": "Bearer wd_live_..." }
    }
  }
}
```

A tool that needs a key, called with none, answers `401` with the sign-in's address (`WWW-Authenticate`), so a client that signs in by OAuth does it then.

Or run it on your machine over stdio. It reads the key from `WIDAR_API_KEY`, else an AI agent's token, or a signed-in CLI's (`WIDAR_TOKEN=$(widar auth token)`), from `WIDAR_TOKEN`.

```json
{
  "mcpServers": {
    "widar": {
      "command": "uvx",
      "args": ["widar-mcp"],
      "env": { "WIDAR_API_KEY": "wd_live_..." }
    }
  }
}
```

A test key (`wd_test_`) works in test mode, where nothing is billed.

## The public checks

These need no key and no account.

| Tool | What it does |
|---|---|
| `check_file` | Checks a file for widar marks and C2PA credentials, as the public detector does, and answers the findings: what was found, who signed it, and when. |
| `check_url` | The same for a URL, fetched once and not kept. |
| `check_verify_page` | Checks a file, a text or a URL against one system's verify page. Free and never counted. |
| `get_signed_result` | The signed, timestamped result of a public check, with the token its answer carried. |

`check_file` and `check_url` share 10 lookups a day for each visitor without an account; past them they answer `402` with the sign-up and plans links. Nothing found says no mark found, never that a person made the file.

## Tools with a key

Every action and read a key may take is a tool, named as in the API: `systems_create`, `markings_create`, `certificates_create`, `verifications_create`, `evidence_packs_generate` and the rest. Each tool's input is the call's own parameters, and its answer is the API's JSON. A refusal comes back as an error that holds the API's `status`, `code`, `message`, `request_id` and `issues`.

- **Marking.** `markings_create` takes the file as `content_base64` with its `file_name` and `content_type` (on the local server, a `path`) and answers the marked file with its mark, credential and timestamp ids. widar keeps no copy, so the answer holds the file; on the local server `output_path` saves it instead.
- **Files.** Every tool that sends a file takes `content_base64`, `file_name` and `content_type` (or `path` on the local server). A tool that answers a file saves it to `output_path` on the local server; on the hosted server it says where to fetch it. On your machine, `path` and `output_path` stay inside the two folders under Run it yourself.
- **Keys.** No tool carries key material. A watermark key you bring is registered here and sent with the CLI (`widar watermark-keys register --key-file`) or an SDK. `certificates_create` takes a certificate request you made, or asks widar to manage the key; this server never makes or holds a private key.
- **Sign-in only.** A few calls only a signed-in member may make, such as removing a member or changing the plan. With a key, their tool answers `403`.
- **Annotations.** Each tool says whether it only reads, whether it deletes, and whether repeating it changes anything, so your client can ask you before one that changes something.
- **Local files.** On the local server, `upload_local_file` sends a file from your machine for a marking batch, a logo or a document asked for in a legal entity's validation, and answers its `upload_id`.

## Toolsets

Your client is shown the tools of a few jobs, so its context stays small: by default the `core` set (signing up, systems, marking, verification, certificates and domains, about 45 tools). Choose others with `--toolsets marking,verify` or `WIDAR_MCP_TOOLSETS` on your machine, and `https://widar.com/mcp?toolsets=marking,verify` on the hosted server.

A toolset is `core`, `all`, a job or a resource, the first word of an action's id (`domains`, `badge`). The jobs are `account`, `marking`, `signing`, `documents`, `certificates`, `verify`, `evidence`, `directory`, `routes`, `billing`, `settings` and `notifications`.

The public checks, `sign_up` and the documentation tools are always shown. Every action stays callable whatever is shown: `search_actions` finds one by what it does, `describe_action` gives its parameters and `call_action` runs it.

## Run it yourself

```bash
uvx widar-mcp                          # stdio
widar-mcp --transport http             # Streamable HTTP at MCP_PATH, MCP_HOST and MCP_PORT
widar-mcp --docs-only                  # the documentation tools alone
widar-mcp --toolsets marking,verify    # the tools listed (default core; all for every one)
```

`WIDAR_BASE_URL` points it at another API address and `WIDAR_SITE_URL` at another docs site. `GET /health` answers on the HTTP transport.

On your machine the server touches files in two folders only. It reads a `path` (and the file `upload_local_file` sends) from `WIDAR_MCP_INPUT_DIR`, and saves to `output_path` in `WIDAR_MCP_OUTPUT_DIR`. Each is the folder the server started in when not set. A path outside its folder, through a symbolic link, or to a hidden file or folder (a name starting with a dot) is refused. `call_read_action` never saves a file.

Over HTTP the server never uses a key of its own: it drops `WIDAR_API_KEY` at start, so each caller sends theirs. Bound to `127.0.0.1` (the default), it answers only a request whose `Host` is `127.0.0.1` or `localhost` at its port, and refuses any web page's `Origin` but its own with `403`. `MCP_ALLOWED_HOSTS` and `MCP_ALLOWED_ORIGINS` (comma-separated) widen either list. A tool that needs no key is limited to 5 calls a second for each client address. That address comes from `X-Forwarded-For` only when the connection is from a proxy listed in `MCP_TRUSTED_PROXIES` (comma-separated addresses or networks). Otherwise it is the connection's own address.

## Documentation

The MCP server's page: https://widar.com/docs/mcp. Every tool's call is on its resource's page at https://widar.com/docs, beside its API call and CLI command.

## Support

Write to support@widar.com, with the request id of the call when you have one. Report a security issue to security@widar.com, as `SECURITY.md` says.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
