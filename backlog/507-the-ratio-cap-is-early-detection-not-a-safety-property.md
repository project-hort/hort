# 507 — The decompression-ratio cap is early detection, not a safety property — **LANDED 2026-12-06**

**The floor is `RATIO_FLOOR_BYTES = MAX_EXTRACTED_BYTES / 16` = 256 MiB, and the
architect accepted the fraction.** The unit left it as the one value to move and
argued it from a rule — *detection must stay at least an order of magnitude
cheaper than the absolute cap it runs ahead of* — with 1/16 the largest
power-of-two fraction that satisfies it, defined **from** the absolute cap so
the relation survives a change to either constant.

**Accepted, and the reason is an asymmetry the rule does not state.** The two
costs are not comparable. A false refusal is a **permanent hold on an artifact**
and on every image binding it, needing operator action to clear. Late detection
costs transient scratch disk and a few seconds, on an archive that is being
refused anyway. So the floor should be as high as the rule allows, which is
where the unit set it. Going further (1/4 = 1 GiB) would leave detection saving
only 4×, at which point the cap is nearly pointless and the honest move would be
removing it — which acceptance 6 reserved as a finding rather than a unit's
choice.

**Known residual, named at the `const` rather than left to be re-diagnosed:**
above 256 MiB written at more than 100×, a large zero-filled file of ordinary
origin — a preallocated database or swap file, a sparse file a layer stores
densely — is still refused. That is the remaining false-positive shape, and it
is documented where the next reader of a report will look.

**Issue:** #474
**Branch:** `agent/474-ratio-floor`

## The defect, measured

The scan extraction's decompression-ratio cap **refuses well-formed, small
archives**, and the result is a permanent fail-closed hold on the layer and
every image that binds it.

Measured on a production layer (surfaced while reporting #473):

| | |
|---|---|
| compressed | 1,862 B |
| ratio allowance | **186,200 B** (1,862 × `MAX_COMPRESSION_RATIO` = 100) |
| uncompressed | 397,312 B |
| actual ratio | **213×** |
| absolute cap | 4,294,967,296 B (4 GiB) |

Extraction aborts at **186 KB** in an extractor whose absolute cap is
**23,066× higher**. The archive is demonstrably sound: `gzip -t` ok, 9 entries,
every path relative and contained.

**Sites, re-measured on `origin/develop` 2026-12-06** (after #471 reworked this
crate):

- `crates/hort-adapters-scanner-trivy/src/extract.rs:97` —
  `MAX_EXTRACTED_BYTES = 4 GiB`
- `:103` — `MAX_COMPRESSION_RATIO = 100`
- `:268-275` — `charge()` computes `ratio_allowance = compressed × ratio` and
  refuses, **on every written byte, with no absolute floor**
- `crates/hort-adapters-scanner-trivy/src/workspace.rs:973` —
  `ExtractError::CompressionRatioCap` maps to `NotAnalysable::UnusableArchive`,
  which gates release **unconditionally**, constituent or not (ADR 0007)

## Why the class is broad

The ratio comes from the ordinary residue of a `useradd`: `faillog`, `lastlog`
and `tallylog` are **zero-filled** and account for 388,000 of the 397,312 bytes.
Zero bytes compress to almost nothing, so the ratio is enormous while the
absolute size is trivial.

**And the legitimate expansion is unbounded.** `lastlog` is sized by the highest
UID and is sparse: a `useradd` with a high UID, or an image that inherits such a
file, produces a zero-filled file of hundreds of megabytes that compresses to a
few kilobytes. So a floor derived from the one measured case merely moves the
false positive to the next image.

## The sentence this item rests on

**The ratio cap is not a safety property. The absolute cap is.**

What is dangerous about a decompression bomb is how many bytes it writes, and
`MAX_EXTRACTED_BYTES` bounds that completely, independent of any ratio. What the
ratio contributes is **early detection** — catching the case cheaply before
4 GiB are written. That is a cost optimisation on detection, not a protection
goal.

The defect is exactly that confusion: a cost optimisation was wired fail-closed
and holds artifacts permanently. **An optimisation that refuses when in doubt is
wired backwards** — in doubt it must admit and let the real bound decide.

The `const`'s own doc shows the slip: it reasons from the distribution of
**large** archives ("gzipped source trees land around 3–5×, and a rootfs layer
of many small text files in the low tens") and applies it to 1,862 bytes. Over
that few bytes a ratio is not a measurement; three zero-filled files make it
213×, a fourth would make it 400×.

## Not configurable, and must not become so

Measured: both bounds are `const`, `ExtractBounds` is `pub(crate)`, and the only
production construction is `ExtractBounds::default_for_scan_materialisation()`
(`workspace.rs`) with no config path. The adapter has neighbouring
`HORT_SCANNER_TRIVY_*` knobs for other limits, so the plumbing exists — it was
deliberately not used here.

**An operator knob is explicitly not the remedy.** It would require every
installation to re-derive this analysis and discover for itself that `useradd`
layers need a higher ratio; and an operator who raises the ratio to let one
layer through weakens bomb detection for everything else in that installation.
The defect is that the ratio is applied where it carries no information, which
is not an operator's call.

## Acceptance

1. **The ratio cap applies only above an absolute floor.** Below the floor
   `MAX_EXTRACTED_BYTES` alone decides.
2. **The floor is a budget decision, not an observation.** It is what we are
   willing to spend on detection — disk and time for a refused archive — **not**
   the largest legitimate expansion seen, which is unbounded. Document that
   reasoning at the `const`, so the next reader does not mistake it for a
   measured maximum and set it too tight again.
3. **Bomb detection stays demonstrably effective**, and both directions are
   tested: an archive with a high ratio **and** a large absolute expansion is
   still refused, at the floor. Not only the newly-admitted case.
4. **A fixture test for the measured case**, built from a fixture and without
   network: a small gzip-tar dominated by zero-filled files, ratio above 100×,
   absolute size well below the floor. **Red before the fix**, showing
   `CompressionRatioCap`.
5. The `MAX_COMPRESSION_RATIO` doc is corrected: it asserts a distribution that
   does not hold for small archives.
6. **No new operator knob.** If the implementation concludes the ratio cap now
   contributes nothing and should be removed outright, that is a **finding for
   the architect** — reasoned, with the price named (a small bomb may then write
   up to 4 GiB) — and not the unit's decision.
7. `CHANGELOG.md` owes an entry: layers that were held permanently are now
   assessed. Name what an operator can do about existing holds.
8. No new uncovered lines, per touched file, with the authoritative run named
   per file. No issue, MR or backlog reference in any code comment, test or YAML.

## Relation to #471 and #473

One confusion, three sites — and this is the **trigger**:

| | site | the abstention is |
|---|---|---|
| **this item (#474)** | `extract.rs:268` | **itself a false positive** |
| #471 (landed) | `gates_release` | booked as "nothing to assess" ⇒ released |
| #473 | `is_terminal` | booked as a terminal verdict ⇒ blocks, displacing a completed one |

#471 landed and formulated the shared sentence — *an abstention is not a
verdict* — notably **without** touching the broad predicate: it made the
**reason** more precise and keyed the exemption on the **role**. That shape is
worth copying here: the narrowest change that makes the statement true.
