# steam-monitor pipeline

Every 15 min CI polls the stable + beta win64 manifests. On a new build it
downloads the DLLs, re-resolves all hook signatures from scratch, and
publishes per-SHA TOMLs. Same entry schema as the legacy feed
(`[FNV-hash] / name / rva / sig`), so the client only needs a URL swap.
IPC interface data goes to `ipc/steamclient/<sha>.toml` in the upstream IPC
schema (`interface_id` / `vtable_rva` plus per-method `method_index` /
`funcHash` / `wrapper_rva` / `fencepost` / `argc`).

1. `tools/fetch_client.py` → `bins/<channel>/` (exit 2 = already published, skip)
2. `tools/resolve_patterns.py` → `pattern/<side>/<sha256>.toml` (any FAIL = nonzero exit)
3. `tools/resolve_ipc.py` → `ipc/steamclient/<sha256>.toml` (any FAIL = nonzero exit)
4. Any FAIL → nothing published, an issue is filed, re-run via `workflow_dispatch`
5. On success: `README.md` is re-rendered (knap, do not hand-edit) and committed with `pattern/` + `ipc/`

Blocked-run triage notes:
- Duplicate prevention: one open issue per beta SHA pair; a green publish
  closes leftover issues whose title SHAs are now published.
- `steamclient` anchor collisions: candidates can be pinned by prologue
  bytes via `PROLOGUE_PINS` in `tools/resolve_patterns.py` (worked example:
  the 1792192922 beta twins for `CUtlBufferEnsureCapacity`).
- IPC funcHash/fencepost re-rolls are handled automatically. The resolver
  extends each wrapper across contiguous chained-unwind prologue fragments,
  finds the two `mov dword ptr [..], imm32` writes followed by calls to the
  same 4-byte append helper, and emits the first as funcHash and the second
  as fencepost. `IPC_IFACES` pins only method indices/argc; an unrecognized
  wrapper shape still fails loudly.
- `GetPipeClient` is a hot interior helper, not a normal function entry. It is
  located by a masked instruction sequence (member displacements vary) plus
  its direct-call count; the old 0x150-byte/+0xA0 layout remains as a legacy
  fallback. Pattern emission also normalizes chained-unwind prologue fragments
  back to the primary function entry, so hooks such as
  `CSteamUIAppControllerRunFrame` do not land mid-prologue.

No TOMLs are shipped or fetched — every hook derives from the DLLs alone.
`tools/migrate_patterns.py` is a seed-era analysis aid, not in the pipeline.

## Local run

```sh
python3 -m unittest discover -s tests
python3 tools/fetch_client.py --out bins/ --channels stable beta
python3 tools/resolve_patterns.py resolve \
  --dll bins/stable/steamclient64.dll --side steamclient --out-dir pattern/
python3 tools/resolve_ipc.py resolve \
  --dll bins/stable/steamclient64.dll --out-dir ipc/
```
