# Reliability

## Error handling

- The program never panics on user input or I/O. Every fallible path returns
  `anyhow::Result` with `.context(...)`; `main` returns `Result<()>` so failures print a
  message and exit non-zero. See [CODING_STANDARDS.md](CODING_STANDARDS.md).
- Destructive-sounding operations are guarded: `init` refuses to overwrite an existing
  vault, `member rm` errors on an unknown member, `get`/`read_secret` errors on a missing
  secret. Preserve these guards.
- `rekey` decrypts each secret with the caller's key and resolves its recipient policy
  before writing anything; if the caller is not a recipient, a blob is bound elsewhere, or
  an explicit list would be left with nobody, it fails with a clear, secret-named error
  rather than producing a corrupt or unreadable blob.
- `add` on an existing secret decrypts it to read the stored policy before writing; a
  policy change also decrypts an existing description *before* the first write, so an
  unreadable/legacy note cannot leave the secret updated but its description stale.
  `grant`/`revoke` likewise encrypt both blobs before writing either.
- **Secret writes are atomic.** `Vault::write_secret` writes to a same-directory temp file
  and renames it over the target, so a reader (or an interrupted `add`/`rekey`) never
  observes a half-written `.age` file.

## Known reliability gaps

- **`rekey` is not transactional** across secrets — a failure midway leaves some secrets
  re-encrypted and some not. It is idempotent (safe to re-run), which is the current
  mitigation.

## Performance constraints

Performance is not a primary concern at this scale (a vault holds tens of small secrets),
but keep these properties:

- **Single self-contained binary**, no runtime dependency on an external `age`/`gpg`.
  Release profile uses `strip = true` + `lto = true` (binary ≈ 1.3 MB).
- Startup is dominated by `clap` parsing and one `age` operation per secret — effectively
  instant. Do not add network calls or background work; the CLI is offline by design (the
  network boundary is the user's own `git push`/`pull`).
- `secret_names` walks the `secrets/` tree recursively; fine for realistic vault sizes.
