# Third-party material

This artefact holds code and data from other projects. The table lists each source, where it sits in the artefact, and the licence as the artefact records it. "Not stated" means the artefact records no licence for that source. Check the upstream terms before you reuse such material.

Each code context in `data/code-contexts/` quotes code from the project named in its `repo_clone_info.repository` field. That code stays under the licence of that project. Files that copy code contexts, such as the human-audit questions, carry the same code.

| # | Kind | Name | Where in this artefact | Source | Licence as found |
| --- | --- | --- | --- | --- | --- |
| 1 | Target program | eShopOnWeb | `target-programs/eshop-onweb/` | https://github.com/dotnet-architecture/eShopOnWeb | MIT (`repo/LICENSE`) |
| 2 | Target program | huginn | `target-programs/huginn/` | https://github.com/huginn/huginn | MIT (`repo/LICENSE`) |
| 3 | Target program | microservices-go | `target-programs/microservices-go/` | https://github.com/gbrayhan/microservices-go | MIT (`repo/LICENSE`) |
| 4 | Target program | express-ts-sqlite | `target-programs/express-ts-sqlite/` | https://github.com/ilkkamtk/express-ts-sqlite, through the fork https://github.com/lattexi/express-ts-sqlite at commit `ec16111` | Apache-2.0 (`repo/LICENSE`); `repo/package.json` declares ISC |
| 5 | Target program | fastapi-realworld-example-app | `target-programs/fastapi-realworld-example-app/` | https://github.com/adr1enbe4udou1n/fastapi-realworld-example-app | No licence file; `repo/README.md:52` states MIT |
| 6 | Target program | spring-support-portal | `target-programs/spring-support-portal/` | None, written for this study | MIT (`repo/LICENSE`) |
| 7 | Dataset | Vul4J | `dataset_curation/data/vul4j/vul4j_dataset.csv`; 87 `data/code-contexts/vul4j-*.json` | https://github.com/tuhh-softsec/vul4j | Not stated |
| 8 | Dataset | Vul4Py | 79 code contexts with `"source": "vul4py"` (`cve-*.json`, `ghsa-*.json`) | https://github.com/tabudz/vul4py | MIT (top-level `README.md`) |
| 9 | Dataset | PyVul | 118 `data/code-contexts/pyvul-*.json` | https://github.com/billquan/PyVul | Not stated (`dataset_curation/prepare/pyvul.py`) |
| 10 | Dataset | CVE-Genie | 70 `data/code-contexts/cve-genie-*.json` | https://github.com/BUseclab/cve-genie | Apache-2.0 (`dataset_curation/prepare/cve_genie.py`) |
| 11 | Dataset | CVEfixes | 65 `data/code-contexts/cvefixes-*.json` | https://zenodo.org/records/13118970 | CC BY 4.0 data, MIT code (`dataset_curation/prepare/cvefixes.py`) |
| 12 | Dataset | OSV, PyPI export (GHSA advisories) | 62 `data/code-contexts/osv-ghsa-*.json` | https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip | CC BY 4.0 (`dataset_curation/prepare/osv.py`) |
| 13 | Dataset | DiverseVul | 52 `data/code-contexts/diversevul-*.json` | https://github.com/wagner-group/diversevul | Not stated (`dataset_curation/prepare/diversevul.py`) |
| 14 | Dataset | CrossVul | 51 `data/code-contexts/crossvul-*.json` | https://zenodo.org/records/4734050 | CC BY 4.0 (`dataset_curation/prepare/crossvul.py`) |
| 15 | Dataset | LAVA-M | 50 `data/code-contexts/lava-m-*.json` | https://panda.moyix.net/~moyix/lava_corpus.tar.xz | Not stated (`dataset_curation/prepare/lava_m.py`) |
| 16 | Dataset | VGX | 50 `data/code-contexts/vgx-*.json` | https://zenodo.org/records/10456622 | CC BY 4.0 (`dataset_curation/prepare/vgx.py`) |
| 17 | Dataset | Juliet (NIST SARD) | 50 `data/code-contexts/juliet-*.json` | https://samate.nist.gov/SARD/downloads/test-suites | Public domain in the United States, CC0 1.0 elsewhere (`dataset_curation/prepare/juliet.py`) |
| 18 | Dataset | ARVO | 50 `data/code-contexts/arvo-*.json` | https://github.com/n132/ARVO-Meta, release v3.0.0 | BSD-2-Clause (`dataset_curation/prepare/arvo.py`) |
| 19 | Dataset | VJBench | 29 `data/code-contexts/vjbench-*.json` | https://github.com/lin-tan/llm-vul | Not stated (`dataset_curation/prepare/vjbench.py`) |
| 20 | Dataset | BigCloneBench, CodeXGLUE release | 100 pairs in `data/semantic-embeddings/clones/bcb/` | https://github.com/microsoft/CodeXGLUE, commit `90f11dc` | C-UDA for CodeXGLUE, CC BY-NC 4.0 for BigCloneBench (`dataset_curation/prepare/bcb.py`) |
| 21 | Dataset | CLCDSA | 100 pairs in `data/semantic-embeddings/clones/clcdsa/` | https://github.com/Kawser-nerd/CLCDSA | Not stated; the solutions are AtCoder and Google Code Jam submissions by their authors (`dataset_curation/prepare/clcdsa.py`) |

Code contexts with `"source": "graftyvul"` hold samples that this study produced. They are not third-party data.
