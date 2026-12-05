# aliaster M6 cutover runbook (Mac `grokbot` workspace, Python -> Rust 1.0)

Status: DRAFT. Nothing in this runbook has been run against the real workspace.
Every step on the Mac needs Master's approval. Steps 4 and later write to the real workspace.

Facts (from 2026-11-26 checks):

| Item | Value |
|---|---|
| Workspace `W` | `/Users/operator/.config/aliaster/grokbot` |
| Deployed Python | `aliaster 0.20.0` from `W/.aliaster/src` @ `274c44c` (Python 3.14 venv `W/.venv`). This is **not** e2ae143. |
| `cases.db` | `user_version 0`; 7 cases, 7 operations; paper case and ref present |
| Cursor | `~/.cursor/mcp.json` `aliaster-bot` -> `W/.venv/bin/aliaster-mcp`, cwd `W`, env keys `ALIASTER_AGENT/CASES/CONFIG` |
| Credentials | Outside `W`: `SIMPLELOGIN_API_KEY_FILE` and `GMAIL_OAUTH_TOKEN_PATH` are listed in `state.json`/`mcp-registration.json` `credential_files`. `W/.env` holds only `ALIASTER_AGENT` and `ALIASTER_DOMAIN_ALLOWLIST`. |
| Policy | `new_send_recipients.mode: allow-all`, daily quota 20 |
| Full backup | `~/.config/aliaster/backups/grokbot-full-20261126-0538` (0700; includes `.venv`; `cases.db` sha256 `e176bdbf…58ad`) |
| Disk | ~4.0 GiB free on the data volume |

Rehearsal findings this runbook depends on:

- **F1.** Rust does not read registration `credential_files`. `aliaster mcp stdio` and `mail call` fail with
  `AliasProvider binding claimed by SEND cannot be constructed` unless `SIMPLELOGIN_API_KEY_FILE` and
  `GMAIL_OAUTH_TOKEN_PATH` are in the process env (or `W/.env`). `aliaster verify` still prints `gate VERIFIED_OPEN`
  without them, so a green verify does not prove that sending will work.
- **F2.** The deployed Python `274c44c` has no `user_version` fence. It opened a Rust `user_version 3` database
  without error. The `CaseStoreSchemaTooNew` fence exists only from e2ae143. So the Python MCP must be **unregistered and
  stopped before** Rust `verify` runs, and it must not be restarted while the database is at v3.
- **F3.** `274c44c` opens both a v2 database and a database after Rust's row-preserving rollback, with no error (box test).

## Hard dependency (F1)

The real cutover requires the `fix/rustcredentialfiles` PR to be merged into develop, and the Mac binary must be built
from a SHA that contains it. With that fix, Rust reads registration `credential_files`, and `verify` fails closed
when SEND credentials are missing. PR: `<PR LINK PLACEHOLDER>`. Until it is merged, step 5's environment-variable
workaround is a fallback only, and it needs approval.

## 0. Pre-checks (read-only)

```bash
W="$HOME/.config/aliaster/grokbot"
df -h "$W"                                    # need >= 2.5 GiB free (rustup ~0.75G, registry ~0.2G, release target ~0.35G)
ls -ld ~/.config/aliaster/backups/grokbot-full-20261126-0538
shasum -a 256 "$W/cases.db" "$W/identities.yaml" "$W/.env"   # compare with the backup; any drift -> take a new full backup (step 1)
/usr/bin/python3 -c 'import sqlite3,sys;c=sqlite3.connect(f"file:{sys.argv[1]}?mode=ro",uri=True);print(c.execute("pragma user_version").fetchone()[0], c.execute("select count(*) from operations where state not in (\"sent\",\"failed\",\"cancelled\")").fetchone()[0])' "$W/cases.db"
# expect: 0 0  (no in-flight outbox rows)
pgrep -fl aliaster-mcp || true               # note any Cursor-spawned server; step 1 stops it before the backup
```

Gmail token validity: check this before step 1's copy, because Rust verify probes the mailbox and the copy must see a quiescent database. Run the Python
`doctor --live` (or Rust `aliaster doctor --live` after install) and wait until that process has exited. If the token has expired, re-run
`aliaster gmail authorize` **before** cutover. The 11-25 preflight failed on a stale Gmail token.

## 1. Backup (fresh, immediately before cutover)

Stop writers before the copy. Quit Cursor, stop the Python MCP, and confirm that no process holds `cases.db` or its journal. A copy taken while that server is still running can tear the SQLite snapshot, and an operation committed after the copy but before shutdown is missing from the backup R3 restores. File counts and a `cases.db` hash check the copy against the quiescent files. They do not make a live database consistent. Keep Cursor and the Python MCP stopped through step 6.

```bash
# 1a. quit Cursor (it respawns MCP servers), then stop any Python aliaster-mcp
pgrep -fl "$W/.venv/bin/aliaster-mcp" || true
pkill -TERM -f "$W/.venv/bin/aliaster-mcp" || true; sleep 2
pkill -KILL -f "$W/.venv/bin/aliaster-mcp" || true
test "$(pgrep -f aliaster-mcp | wc -l | tr -d ' ')" = 0 && echo "no aliaster-mcp running"
test "$(lsof -t "$W/cases.db" "$W/cases.db-wal" "$W/cases.db-journal" 2>/dev/null | wc -l | tr -d ' ')" = 0 && echo "no process holds cases.db"
# do not copy until both lines have printed

# 1b. copy only after both gates printed
TS=$(TZ=Asia/Hong_Kong date +%Y%m%d-%H%M)
cp -Rp "$W" ~/.config/aliaster/backups/grokbot-full-$TS && chmod 0700 ~/.config/aliaster/backups/grokbot-full-$TS
cp -p ~/.cursor/mcp.json ~/.config/aliaster/backups/grokbot-full-$TS/home-cursor-mcp.json
# verify the copy: file counts plus shasum of cases.db, identities.yaml, .env
```

## 2. Install the Rust binary (needs approval: rustup about 1.3 GiB)

Option A (preferred): build on the Mac.

```bash
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.100.0
git clone https://github.com/zonzideka/aliaster.git /tmp/aliaster-1.0 && cd /tmp/aliaster-1.0 && git checkout <M6 SHA on develop/master>
scripts/package-release.sh aarch64-apple-darwin        # dist/aliaster-<ver>-aarch64-apple-darwin.tar.gz + .sha256
mkdir -p ~/.local/share/aliaster/versions/<ver> ~/.local/bin
tar -C ~/.local/share/aliaster/versions/<ver> -xzf dist/aliaster-*-aarch64-apple-darwin.tar.gz
ln -sfn ~/.local/share/aliaster/versions/<ver>/aliaster ~/.local/bin/aliaster
aliaster --version                                     # build id must name the approved SHA
```

Option B: a darwin tarball built elsewhere. Verify `shasum -a 256 -c` against its `.sha256` file.
Cross-building on Linux fails at link time without the macOS SDK (Security/CoreFoundation).
After installing, remove `target/` and optionally run `rustup self uninstall` to free disk.

## 3. HARD PRECONDITION: stop and unregister the Python MCP (F2)

Step 1 already quit Cursor and stopped the Python MCP before the backup. Keep both stopped through step 6. Repeat the process checks below, then remove the `aliaster-bot` entry. Do not run step 4 or later until every check passes. The deployed `274c44c` Python has no
`user_version` fence and silently opens a v3 database.

```bash
# 3a. back up the Cursor config before touching it
cp -p ~/.cursor/mcp.json ~/.config/aliaster/backups/grokbot-full-$TS/home-cursor-mcp.pre-step3.json
# 3b. quit Cursor (it respawns MCP servers), then kill any Python aliaster-mcp from the grokbot venv
pgrep -fl "$W/.venv/bin/aliaster-mcp" || true
pkill -TERM -f "$W/.venv/bin/aliaster-mcp" || true; sleep 2
pkill -KILL -f "$W/.venv/bin/aliaster-mcp" || true
# 3c. remove the Python aliaster-bot entry (step 6 writes the Rust entry)
/usr/bin/python3 - <<'EOF'
import json, os
p = os.path.expanduser("~/.cursor/mcp.json"); d = json.load(open(p))
removed = d.get("mcpServers", {}).pop("aliaster-bot", None) is not None
tmp = p + ".tmp"; json.dump(d, open(tmp, "w"), indent=2); os.chmod(tmp, os.stat(p).st_mode & 0o777); os.replace(tmp, p)
print("aliaster-bot removed:", removed)
EOF
# 3d. confirm
test "$(pgrep -f aliaster-mcp | wc -l | tr -d ' ')" = 0 && echo "no aliaster-mcp running"
test "$(lsof -t "$W/cases.db" "$W/cases.db-wal" "$W/cases.db-journal" 2>/dev/null | wc -l | tr -d ' ')" = 0 && echo "no process holds cases.db"
```

Gate: Rust (and the e2ae143 migration in step 4) may open `cases.db` only after both "no aliaster-mcp running" and
"no process holds cases.db" have printed. Keep Cursor closed until step 6.

## 4. Python e2ae143 v0 -> v2 migration

The migration opens `cases.db` once with the e2ae143 `CaseStore`. It is idempotent and offline.

```bash
git -C /tmp/aliaster-1.0 worktree add /tmp/aliaster-e2ae143 e2ae143
python3.11 -m venv /tmp/aliaster-e2ae143-venv && /tmp/aliaster-e2ae143-venv/bin/pip install -e /tmp/aliaster-e2ae143
cd "$W" && /tmp/aliaster-e2ae143-venv/bin/python -c 'from pathlib import Path; from aliaster.cases import CaseStore; CaseStore(Path("cases.db")).close()'
# expect user_version 2; cases/operations counts unchanged; mail_ref_identities backfilled (rehearsal: 40 rows); integrity_check ok
```

## 5. Rust verify (v2 -> v3 plus the pre-Rust bundle)

```bash
cd "$W"
export ALIASTER_CONFIG="$W/identities.yaml" ALIASTER_CASES="$W/cases.db" ALIASTER_AGENT=<principal from mcp-registration env>
export SIMPLELOGIN_API_KEY_FILE=<path from credential_files> GMAIL_OAUTH_TOKEN_PATH=<path from credential_files>   # F1; never echo the values
aliaster verify --workspace "$W" --actor operator        # expect "gate VERIFIED_OPEN"
aliaster doctor --workspace "$W"                         # expect cases_schema user_version 3, workspace_gate VERIFIED_OPEN
aliaster secrets status                                  # expect simplelogin_api_key configured, gmail_oauth configured
ls "$W/.aliaster/backups/"                               # expect pre-rust-<utc_ts>/
```

## 6. Rewire Cursor to Rust

```bash
aliaster mcp install --workspace "$W" --target ~/.cursor/mcp.json --agent <principal>
```

Then confirm that `mcpServers.aliaster-bot` runs `aliaster mcp stdio` and that its env carries
`ALIASTER_CONFIG`, `ALIASTER_CASES`, `ALIASTER_AGENT`, `SIMPLELOGIN_API_KEY_FILE` and `GMAIL_OAUTH_TOKEN_PATH`
(paths only). If `mcp install` does not write the two `*_FILE`/`*_PATH` keys, add them to `W/.env` as paths
instead (F1; this changes the Python `.env` fingerprint, so do it only after the Python gate is retired).
Restart Cursor.

## 7. Verification (no mail yet)

- `aliaster doctor --live --workspace "$W"` passes: a read-only facade probe, no send.
- MCP `initialize` plus `tools/list` from Cursor shows exactly `mail.send_mail`, `mail.reply_thread`, `mail.search_mail`, `mail.get_thread`.
- `mail.search_mail` and `mail.get_thread` on the paper case work (READ only).
- Responses contain no reverse-alias plaintext.
- Sends happen only in GATE-14, after separate approval (see `gate14-acceptance-outline.md`).
- Known policy gap: closed in the Rust engine as Implemented-unverified. `mail.reply_thread` applies the new-send decision to the real counterpart of the address the transport would use (inbound From, or the stored reverse-alias hop when the latest message is outbound). Python e2ae143 still does not filter replies. Do not call `mail.reply_thread` as part of the already-recorded GATE-14 run. S3 can now be scheduled as a separate record. `mail.get_thread` still drops reverse-alias transport addresses; that read is not the authorization check (see `gate14-acceptance-outline.md`).

## 8. Rollback

Choose by what has happened since step 5.

**R1. Default row-preserving rollback (any time; keeps every post-cutover row).**

```bash
# stop Cursor / the Rust MCP first
aliaster rollback --workspace "$W" --actor operator --cursor-mcp ~/.cursor/mcp.json
# rehearsal output: user_version 2; restored answers.json, .aliaster/state.json, discovery.json,
# mcp-registration.json, cursor-mcp.json, cursor-mcp-target; "restored cursor mcp command"
```

Then restore the Python runtime from the full backup (`.venv` is not touched by Rust, but restore it if it changed):

```bash
B=~/.config/aliaster/backups/grokbot-full-20261126-0538   # or the step-1 backup
rsync -a --delete "$B/.venv/" "$W/.venv/"
cp -p "$B/../grokbot-full-<TS>/home-cursor-mcp.json" ~/.cursor/mcp.json     # if rollback did not restore it exactly
```

The rollback prints "Python gate proofs changed after cutover" and the reopen sequence
(`template reprove-binding`, `preflight`, `activate-identity`, `finalize`, `install-mcp`). Those steps make live probes,
so run them only with Master's approval. In the rehearsal, the restored state/answers/discovery/identities/.env were
byte-identical to the pre-cutover copy. F3 shows the deployed 274c44c Python opens the rolled-back v2 database.


**R1 real step f (checked in the M6 window; this is the real proof for rehearsal step f).** CI accepted the synthetic proof.

1. After `aliaster rollback`, restore `W/.venv` and `~/.cursor/mcp.json` from the full backup (above).
2. With Master's approval (live probes, no mail), run the printed template reprove sequence from `W/.venv/bin/aliaster`:
   `template reprove-binding`, `template preflight`, `template activate-identity`, `template finalize`, `template install-mcp --target ~/.cursor/mcp.json`.
3. Python gate check, no network writes:
   `cd "$W" && W/.venv/bin/python -c '...TemplateRuntimeGate(W, ...).verify("mail.send_mail")'` must not raise
   (same call as `scripts/rehearse_python_replay.py`).
4. Replay one `request_id` that was sent during the cutover window (for example the first GATE-14 send) through Python `mail.send_mail`
   with the same arguments. Expected: the stored `sent` receipt comes back (same `message_id`, `thread_id`, `case_id`), no new
   Gmail message, the `operations` row count is unchanged, and `agent_daily_quota` is not incremented.
5. Record the outcome as scenario `R1-f` in `docs/ACCEPTANCE-1.0.md`.

Note: the deployed venv is `274c44c`, not e2ae143. If the reprove sequence or the gate rejects the v2 database, stop and report.
Do not hand-edit `cases.db`.

**R2. Full snapshot (only if no operation advanced after cutover).**

```bash
aliaster rollback --workspace "$W" --full-snapshot
```

Rust refuses with `full snapshot refused because pre_cutover_outbox_digest changed; use row-preserving rollback`
once anything was sent.

**R3. Full restore from the file backup (last resort; loses post-cutover rows).**

Stop everything. Move `W` aside to `W.failed-<ts>` (do not delete it). Then run
`cp -Rp ~/.config/aliaster/backups/grokbot-full-<TS> "$W"`, restore `~/.cursor/mcp.json` from
`home-cursor-mcp.json`, and restart Cursor. Any mail sent after cutover then exists only in
`W.failed-<ts>/cases.db`. Reconcile it manually before any Python resend.

## Preflight 2026-11-26 (read-only, 05:51 HKT)

| Check | Result |
|---|---|
| Disk free (data volume) | 4.0 GiB (98% used). Enough for rustup (about 1.3 GiB) with about 2.7 GiB left; tight. |
| Backup `grokbot-jaozi-20261125-214635` | exists, 0700, 164K, 8 files (not a full workspace; not usable for rollback) |
| Backup `grokbot-full-20261126-0538` | exists, 0700, 179M, 5414 files (includes `.venv`) |
| Live `cases.db` | `user_version` 0; cases 7; operations 7 (all `sent`); paper case 1; paper ref 1 |
| Non-terminal operations (pending/preparing/sending/reconcile_required) | 0 |
| Python `aliaster-mcp` from `grokbot/.venv` | 0 running (no `aliaster-mcp` at all) |
| Processes holding `cases.db` (lsof) | 0 |
| Gmail token file | present, outside the workspace, mode 0600, mtime 2026-10-28 11:15 HKT, `type` authorized_user, has refresh token; access-token `expiry` 2026-10-28T04:15:53Z (= 12:15 HKT, already past, which is normal for a cached access token) |
| Gmail refresh-token validity | **unknown**: proving it needs a live probe (not run). The file mtime predates the 11-25 re-authorization note, so confirm with an approved `doctor --live` before step 5. |
| `rustc` / `cargo` / `~/.cargo` | absent / absent / absent |
