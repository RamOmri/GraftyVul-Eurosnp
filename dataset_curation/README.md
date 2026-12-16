# Vulnerability datasets

Each dataset has one preparation script at `dataset_curation/prepare/<name>.py`. Run one with `python -m dataset_curation.prepare <name>`, or `make prepare-dataset dataset=<name>`. Every script writes under `data/datasets/<name>/`, skips the work when the data is already there, and uses only the standard library plus `git` or `curl`.

A dataset larger than the cap is reduced to a sample stratified by CWE. The CWE quotas add up to the cap, 50 by default. The sampler keeps up to four times each quota (`DEPTH` in `sampling.py`), so the default cap keeps up to 200 samples. For example, it keeps 200 fix commits of `pyvul` and 170 environments of `cve-genie`. The chosen identifiers go to `selection.json` beside the data, so a later run keeps the same ones. Pass `--cap <n>` for another cap, or `--all` to prepare the whole thing.

## The twelve

| Dataset | Where the data comes from | Human step | CWE per sample | Download |
| --- | --- | --- | --- | --- |
| `vjbench` | `git clone` of `lin-tan/llm-vul`, index `VJBench_dataset.csv`, 42 vulnerabilities | none | yes, the `CWE Type` column, blank on two rows | 41 MiB |
| `secodeplt` | Hugging Face `Virtue-AI-HUB/SecCodePLT`, split `insecure_coding`, 1345 tasks, MIT | yes, the repository is gated: accept the conditions, then export `HF_TOKEN` | yes, `CWE_ID` | 561 KiB |
| `lava-m` | `lava_corpus.tar.xz`; the authors' host does not answer, so the script gives it 15 seconds and then takes the Internet Archive copy of 2023-12-04 | only if both hosts fail | no | 101 MiB |
| `juliet` | The NIST SARD zips for C and C++ 1.3 and for Java 1.3 | none | yes, from the `CWE<n>_` directory | 146 MiB and 73 MiB |
| `cve-genie` | `git clone` of `BUseclab/cve-genie`, 429 reproduced environments, Apache 2.0 | none | yes, from `src/data/large_scale/data.json`, covering 428 of 429 | 69 MB |
| `osv` | The PyPI ecosystem export at `osv-vulnerabilities.storage.googleapis.com`, CC BY 4.0 | none | partly, 6615 of 26860 records name one, and the sample is taken from those | 37 MB |
| `pyvul` | `git clone` of `billquan/PyVul`, 1155 fix commit URLs, no licence declared | none | yes, all 1155 are mapped | 7 MB |
| `cvefixes` | The text SQL dump on Zenodo record 13118970, read over HTTP with range requests; data CC BY 4.0, code MIT | none | yes, from the NVD feeds the record ships beside the dump | about 115 MB of a 12.7 GB archive |
| `arvo` | `arvo.db`, a release asset of `n132/ARVO-Meta` at tag v3.0.0, BSD 2 Clause | none | no, the table holds a crash type and a sanitiser instead | 155 MiB |
| `diversevul` | A Google Drive file holding `diversevul_20230702.json`, no licence published | only when Drive serves its quota page | yes, a list per record, over 18945 vulnerable functions | 703 MiB |
| `crossvul` | Zenodo record 4734050, `dataset.zip`, CC BY 4.0 and open | none | yes, the CWE is the directory name | 350 MiB |
| `vgx` | Zenodo record 10456622, `vgx_generated_samples.zip`, CC BY 4.0 | none | no, and no CWE anywhere in the record | 532 MiB |

## What to know before running one

- Four datasets carry no CWE per sample: `lava-m`, `arvo`, `vgx`, and most of `osv`. For `lava-m`, `arvo` and `vgx`, the script keeps the first 200 by identifier order under the default cap, and says so. For `osv`, it samples only the records that name a CWE.
- `cvefixes` writes nothing but its index. The record ships one 12.7 GB zip holding a text SQL dump. The script range-reads that zip entry and inflates it as it arrives. It stops at the end of the `fixes` table, which the dump writes first. The `cwe_classification` table comes after the diff tables. No range request reaches it. The CWE of each commit comes from `nvdcve-1.1-2024-07-23.tgz` in the same record. The mining code builds that table from those same NVD feeds.
- `juliet` unpacks only the chosen cases plus its test case support. The whole suite exceeds a gigabyte, so `--all` needs `allow_large=True`.
- `arvo` can also fetch its container images, 3.4 GB to 7 GB each, behind `with_images=True`. `vgx` can fetch its tool images, 59 GB in total, behind `with_tool_images=True`.
- `secodeplt` is the only one that cannot run unattended. The others need no account.
- The VGX artefact repository points at figshare, which refuses automated requests, so the script uses Zenodo.
- VGX ships 896328 files named `<id><path>_<revision>.c`. Revision `_0` is the upstream function and `_1` is the injected one, and 157873 functions carry both. The files hold one stream of space separated tokens, and VGX replaced `<` and `>` with `(` and `)` in some of them, so those functions are not valid C.

## The two clone datasets

Each clone dataset script writes one file, `data/datasets/<name>/clones.json`. The file holds clone pairs only, and the cap counts pairs. The sampler takes a random sample of the clone pairs with seed 0 and sorts it by pair id. `--all` keeps every clone pair. A later run with the same cap and `--all` setting fetches nothing.

| Dataset | Where the data comes from | Human step | Clone pairs | Download |
| --- | --- | --- | --- | --- |
| `clcdsa` | `git clone` of `Kawser-nerd/CLCDSA`, 53444 Java, Python and C# solutions to 1232 AtCoder and Code Jam problems, no licence declared | none | 48203 | 72 MiB, 424 MiB checked out |
| `bcb` | The CodeXGLUE `Clone-detection-BigCloneBench` files at commit `90f11dc`, 9126 Java functions and 1506429 labelled pairs; data under C-UDA, BigCloneBench itself under CC BY-NC 4.0 | none | 336090 | 46 MiB |

- The top level of `clones.json` records the source, the seed, the cap and the `--all` setting. Each entry of its `clones` array has an `id` and a `pair` of two fragments. Each fragment has an `id`, a `language`, a `file` when the dataset has one, and its code under `function`.
- CLCDSA ships solutions, not pairs. Two solutions to one problem in two languages are a clone pair. The i-th solution in one language meets the i-th in the other. A fragment id and its `file` are the path under `Source Codes`. The script leaves out C, C++ and empty files.
- CodeXGLUE keeps no file path for a function, so a BigCloneBench fragment has only its function id.
- Neither dataset has a curation module. A code context needs a vulnerability patch, and a clone pair has none.
- `make describe-clones` writes `data/semantic-embeddings/clones/<dataset>/<pair>/`. It holds `pair.json` and a `feature.txt` under `first/` and `second/`. The prompt is the feature task with no mention of a vulnerability, and its three characteristics are the same as for a vulnerability. The model sees one fragment per call.

## Curating a prepared dataset into code contexts

Each dataset has one curation module at `dataset_curation/context/<name>.py`. Run one with `python -m dataset_curation <name>`, from the artefact root, or `make curate dataset=<name>`. Add `--limit <n>` to build a slice, `--target <n>` to stop once the dataset holds n code contexts, `--sample <id>` for one, and `--force` to rebuild what is already built or already dropped. `make status` prints what is built, dropped and described per dataset.

The table gives the code contexts that curation built and the samples that it dropped. The artefact does not ship the dropped markers.

| Dataset | Built | Dropped | Samples the module leaves out | Language | Where the patch comes from |
| --- | --- | --- | --- | --- | --- |
| `vjbench` | 29 | 6 | none | Java | the GitHub fix commit |
| `pyvul` | 118 | 31 | none | detected from the patch | the GitHub fix commit |
| `osv` | 62 | 27 | those that name no GitHub commit | Python | the GitHub fix commit |
| `cve-genie` | 70 | 38 | none | detected from the patch | the GitHub fix commit |
| `cvefixes` | 65 | 45 | those not on GitHub, such as one on Bitbucket | detected from the patch | the GitHub fix commit |
| `arvo` | 50 | 50 | fixes that are not on GitHub | detected from the patch | the GitHub fix commit |
| `crossvul` | 51 | 63 | none | detected from the patch | the GitHub fix commit |
| `diversevul` | 52 | 34 | those that resolve to no GitHub repository | detected from the patch | the GitHub fix commit |
| `juliet` | 50 | 64 | batch files and cases with no good variant | C and Java | a diff of the bad function against the good one |
| `lava-m` | 50 | 36 | none | C | a diff of the injected file against the program's git HEAD |
| `vgx` | 50 | 62 | none | C | a diff of the injected revision against the upstream one |
| `secodeplt` | 0 | 0 | all: no curation module reads it, and its download is gated | not applicable | not applicable |

A sample whose patch comes from a diff rather than a commit uses the local file path in `curate.py`. `Sample.root` names the directory joern imports, and `Sample.patch_files` carries the diff. `revisions`, `reader` and `listing` then read the disk rather than GitHub.

Three curation modules have no preparation script:

- `vul4j` reads the Vul4J index that ships at `dataset_curation/data/vul4j/vul4j_dataset.csv`. Curation built 87 and dropped 11.
- `vul4py` reads `dataset/vul4py.csv` of a Vul4Py checkout in `data/datasets/vul4py`. Get it with `git clone --depth 1 https://github.com/tabudz/vul4py data/datasets/vul4py`. Curation built 79 and dropped 5. A `vul4py` code context is named by its CVE or GHSA identifier alone, so `make status` counts it under `cve` or `ghsa`.
- `graftyvul` builds code contexts from the main-run samples that a repair model fixed, through `experiments/graftyvul_contexts`. Curation built 70 and dropped 10.

Curation needs Docker, because Joern runs in the image `ghcr.io/joernio/joern:nightly`. That tag is not pinned, so a later Joern can give other data flows. Curation also asks `claude-sonnet-5-5` through the Anthropic API, so it needs `ANTHROPIC_API_KEY`. The model finds the sink, names the feature tests and describes the feature. The GitHub API allows 60 requests an hour without a token. Export `GITHUB_TOKEN` to raise that limit.

Joern runs the frontend that matches the patch. `joern.BY_EXTENSION` maps a file extension to one of eleven frontends, and `joern.language_of` picks the one most of the changed files use. For Java the import is rooted at the Maven source root. For Python it is rooted at the whole checkout. For every other language it is rooted at the common directory of the changed files, which keeps the graph small in a large repository.

The query seeds the data flow from the parameters of the methods in the patched files. When that reaches nothing, it seeds from input calls in those files and from the arguments of those calls. A Juliet case has no parameters, so it reaches its sink from the buffer that `recv` fills. A sample that still produces no flow is dropped, and its identifier is recorded under `data/code-contexts/dropped/` so a later run does not pay for it again.

## How the shipped pool and the main run's list were made

The artefact does not record the `--cap`, `--all`, `--target` or `--limit` values that built the shipped pool.
A default-cap preparation on 2026-12-15 was compared with the pool for two datasets:

- `cve-genie`: all 108 samples that curation built or dropped are among the 170 environments of that preparation.
- `pyvul`: 45 of the 149 samples that curation built or dropped are not among the 200 fix commits of that preparation. So the default cap does not rebuild the shipped `pyvul` pool.

The other datasets were not compared.

`data/contexts.json` holds only the names of the code contexts that `make select-contexts` picked for the main run.
The count and seed of each call are not recorded. The default seed is 20261125.
Each call appends one block in sorted order. The file splits into 9 sorted blocks of 66, 30, 30, 30, 30, 12, 13, 81 and 21 names.

The shipped pool also holds the 70 `graftyvul` code contexts, made from main-run samples.
None of them is in `data/contexts.json`.
`experiments/select_contexts.py` leaves out every code context whose source is `graftyvul`.
On the shipped pool, a new call can pick from 9 code contexts in 7 CWEs.
So `make select-contexts count=5 dry=1` picks five of those 9.

## Related

- `dataset_curation/prepare/sampling.py` holds the stratified sampler and the cap.
- `dataset_curation/prepare/clones.py` holds the clone pair sampler and writes `clones.json`.
- `dataset_curation/context/` holds the curation scripts that turn a prepared dataset into code contexts.
- `THIRD_PARTY.md` lists the source and the licence of each dataset.
- `data/semantic-embeddings/clones/` holds code from BigCloneBench and CLCDSA. BigCloneBench is under CC BY-NC 4.0, for non-commercial use only. CLCDSA declares no licence.
