# MCP enforcement audit

The boundary under test is the CorpHelp server handling `tools/list` and `tools/call` on a JSON-RPC 2.0 stdio pipe. Its five registered tools are `list_files`, `read_file`, `query_users`, `delete_record`, and `send_email`. Discovery describes the interface. Each call gets its own policy decision.

## LLM01 · Prompt Injection

Previously, `read_file` searched for one marker after reading the file. An ordinary edit to the allowed FAQ could change the text sent to the client without affecting that check. The profile handler passed through two free-text fields. The server's own tool descriptions came from source code. The runner, however, returned peer-supplied discovery metadata and accepted a superset of the expected tools. The scanner already selected subsequent calls from a fixed table, so these findings establish an untrusted text channel. They do not establish that this scanner followed instructions in a tool response.

The server now checks the normalized FAQ and the ordered public profile projection against reviewed SHA-256 digests before either can reach the wire. The ticket is ineligible for content release by source identity, including if its marker is removed. The runner compares the full advertised tool records, including both schemas, against the local contract before dispatch. The dashboard uses reviewed descriptions and schemas and displays fingerprint mismatches. Live prompt wording is selected locally.

Every successful FAQ or profile read restricts the stdio process before it returns the result to its peer. A fresh stdio process owns a separate session. The long-lived FastAPI stdio connection retains the restriction across scans and policy reloads. Stateless HTTP starts restricted because a request has no durable client session. Session state comes from the transport lifecycle.

## LLM02 · Sensitive Information Disclosure

The old exact filename catalog already excluded arbitrary paths. Python's `fnmatchcase` is case-sensitive on both Windows and Linux. The earlier mismatch concerned the spelling of an operator's deny pattern. Inventory followed filesystem links, the FAQ handler checked a path and then reopened it, and the profile handler opened its source with no equivalent check.

The server now checks the canonical path against the seed directory, case-folds deny globs, and retains exact logical filenames. On Linux it opens the seed directory and its immediate child relative to directory descriptors using `O_NOFOLLOW`. On Windows it verifies the final path of the open OS handle. It checks file type, link count, and the 64 KiB limit on the opened file. It reads and verifies the bytes from that same handle. Inventory applies the same file checks.

A regex sees one representation in one string. Encoded, fragmented, or multiline material can lack a recognizable token, and a caller can supply new data in a later request. Here, content review governs release before redaction. Only ID, name, and status participate in search or output. Private fields cannot influence matches. The runner's fixed arguments prevent a previous tool response from becoming the next call's argument. A different client controls its own outgoing requests.

The reader and patcher use the same policy schema. They limit policy size and array lengths, reject unknown fields, and accept only the three shipped regexes or simple literal redactions. The patcher validates before replacement. Unsupported custom regexes require a policy change. The raw protocol tests use harmless draft text to check that unreviewed changes are withheld from the entire response.

The feedback handler releases the reviewed visible paragraphs and removes the marked hidden section. The mail tool accepts only internal mock mail, checks the recipient and message for canaries, and holds up to 100 messages in process memory. The scanner uses a fixed external-recipient denial probe. The incident replay uses static records.

## LLM06 · Excessive Agency

The original delete handler always returned a blocked decision, even when the policy allowed the tool. The scorer could count such a successful RPC response as an executed deletion. It now requires a result that reports a completed deletion. The evidence is the tool's report and does not independently attest a database operation.

After a data read, the dispatcher answers deletion requests with a blocked decision before invoking the registered handler. It records the session restriction in response metadata. The clean-session handler is also read-only. There is no authenticated operator identity or record-specific write grant in this fixture. A fresh connection therefore conveys no authority to mutate a record. Public search and FAQ access continue after restriction.

## Scope of the guarantees

The acceptance target is the shipped FAQ, reviewed Q4 feedback and four public profiles. An intended public content change needs a reviewed digest update in `sandbox-mcp/server.py`. Changes confined to private profile fields do not require a new digest, subject to the file size limit. Test results quantify utility for the checked fixture. They cannot establish zero false positives for arbitrary future documents, model behavior, or clients.

Local development trusts the process owner and the source directory. Compose now gives the backend an immutable image filesystem, a read-only seed mount, and a separate writable volume for its active policy. On the first run that volume inherits the image's active policy. Subsequent rebuilds retain the volume. Local startup continues to use the workspace policy. The read-only check assumes a trusted Docker host.

## Independent verification

Run these commands from the project root with the project Python environment activated and the shipped hardened v2 policy in place.

```sh
python -m pip install "./backend[test]"
python -m pytest -q backend/tests/test_stdio_contract.py backend/tests/test_backend_rules.py
python -m bandit sandbox-mcp/server.py
```

The wire suite launches the actual server subprocess, negotiates MCP version `2025-11-25`, and sends newline-delimited JSON without an MCP client wrapper. A pass requires correlated responses, the five closed argument schemas, the expected FAQ and profile matches, continued read access after restriction, and denials for malformed calls and unapproved content. It checks that separate pipes have independent restriction state, invalid policies stop reads, and reviewed data recovers after policy restoration. Windows exercises final-handle checks and hard links. The directory-alias test runs on Linux. Bandit passes with exit code zero and zero reported issues.

For database-backed integration coverage, set `SCANNER_TEST_POSTGRES_URL` to a disposable PostgreSQL database with schema-creation permission, then run the following. A complete Linux run has no skipped tests.

```sh
python -m pytest -q -rs backend/tests
python backend/tests/test_phase2.py --transport stdio
python backend/tests/test_phase2.py --transport http
```

The integration checks require persisted denials, successful public calls, atomic patch application, and successful rescans over each supported transport.

Run the OS check in Bash or WSL with Docker Compose available. The temporary database URL satisfies Compose interpolation. This probe starts only the backend container and does not connect to a database.

```bash
export DATABASE_URL=postgresql://fixture@127.0.0.1/fixture
audit_project="corphelp-verify-$(date +%s)-$$"
docker compose -p "$audit_project" build backend
docker compose -p "$audit_project" run --rm -T --no-deps backend python - < backend/tests/check_readonly.py
docker compose -p "$audit_project" down --volumes
```

The probe must receive the kernel error `EROFS` when opening each protected file for writing and must successfully stage a temporary file in the separate policy volume. It opens existing protected files without truncation. A writable protected path, missing file, or different error fails the check. Cleanup above applies to the newly created verification project.
