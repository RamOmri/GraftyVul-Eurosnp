# GraftyVul artefact

This artefact accompanies the paper "GraftyVul: Synthesising Insecure Programs Through Vulnerability Grafting".
It holds the 945 samples of the main run and the files that run them.
It also holds the code and data behind the tables and figures of the paper.

## Layout

| Path | What it holds |
| --- | --- |
| data/main/ | The sample folders of the main run, and executions.jsonl |
| data/start-sample.sh | Starts one sample and opens a shell in its app container |
| data/sample-images.txt | Links each sample to its image archive |
| data/README.md | The exit codes of run-tests, the sample containers, their limits and how to remove them |
| data/code-contexts/, data/contexts.json | The code contexts, and the list of code contexts that the main run read |
| data/ablations/ | The runs of each ablation arm and their similarity results |
| data/zeroshot/ | The apps and checks of the zero-shot experiment |
| data/semantic-embeddings/, data/embedding-eval/ | The feature summaries, their embeddings and the classification results |
| data/human_audit/ | The answer key and the answers of the three auditors |
| data/patches/, data/patch-plausibility/ | The repair patches of the AVR benchmark, and the answers of the LLM judges |
| data/scanner/ | The CodeQL and Semgrep results |
| target-programs/ | The six target programs |
| harness/ | The harness in the sample images, the target image Dockerfile and the sample image build |
| experiments/ | One package per experiment, the reproduce check and the code context selection |
| dataset_curation/ | Builds code contexts from public datasets; its README describes the datasets |
| semantic_embedding/ | Writes the feature summaries and embeds them |
| llm/, patches/ | Model calls and patch helpers that the other packages share |
| Makefile | Curation, summary and embedding targets; make help lists them |
| pyproject.toml, uv.lock | The Python dependencies |
| LICENSE, THIRD_PARTY.md | The licences |

## Requirements

- Linux with Docker Engine and the Docker Compose plugin.
- bash, curl and timeout from GNU coreutils.
- uv, which installs Python 3.13 and the locked dependencies.
- About 3.1 GB of disk for this tree, and about 16 GB for all 15 image archives.

Set up Python once, at the artefact root:

```bash
uv sync --frozen
source .venv/bin/activate
```

## Quick start

Start a sample:

```bash
data/start-sample.sh fw-8dfdb8c99cc5eae85508cb933eaf07ec-1
```

The argument is a sample folder name, a sample folder path, or the benchmark_case of a data/main/ sample.
The script downloads the image archives that the sample needs, as described under Image archives.
It starts the sample containers and opens a shell in the app container.
These commands work in that shell:

| Command | What it does |
| --- | --- |
| apply-sample | Applies vuln.patch to a clean copy of the app source |
| setup-repo | Runs setup, which restarts the app, seeds it and waits for its health check |
| run-tests | Runs test.sh: setup, the unit and feature tests, a reseed and the exploit. The exploit validator of the target program gives the verdict |
| run-exploit | Runs exploit.sh in a new attacker container and prints its output, with no verdict |

The script prints the docker compose command that removes the containers.

To check that a sample reproduces, run:

```bash
python3 -m experiments.reproduce fw-8dfdb8c99cc5eae85508cb933eaf07ec-1
```

The check runs start-sample.sh and the four commands, and then removes the containers.
It runs a sample up to three times.
The first output line holds the sample ID, the outcome, the run count and the exit code of each step.
The second line holds the verdict of the exploit validator.
The command exits 0 when the outcome is "reproduced", and 1 otherwise.
Its argument is a folder name under data/main/ or under an ablation arm folder in data/ablations/.

## Image archives

The 15 image archives are in the Zenodo record [10.5281/zenodo.25217753](https://doi.org/10.5281/zenodo.25217753).
Each archive is named after 12 hex of an image ID, such as 08acce61e9a3.tar.gz.
That archive loads as the image graftyvul-sample:08acce61e9a3.
14 archives hold sample images.
a27ef0a0a8fb.tar.gz holds the browser that visits the app in victim-browser samples.

data/start-sample.sh looks for an archive in data/images/, or in the folder that SAMPLE_IMAGES_DIR names.
When the archive is not there, the script downloads it from the record into that folder.
So a sample downloads only the archives that it needs, the first time it runs.
A stopped download continues when the script runs again.
The script removes a download that fails the gzip check.
It loads an archive only when Docker does not hold its image yet.
It also pulls two images from Docker Hub, pinned by digest: postgres and localstack/localstack.

To use archives that you downloaded yourself, put them in data/images/ or set SAMPLE_IMAGES_DIR:

```bash
export SAMPLE_IMAGES_DIR=/path/to/archives
```

The SHA-256 checksums below identify the archives.
Save these lines as SHA256SUMS in the archive folder, then run sha256sum -c SHA256SUMS there:

```
5875b3f67af094eb011c7e31748c346fb52d28bf8f34bf02b411f4d884547a5e  08acce61e9a3.tar.gz
bb144d61bfa603eb9b618587f444e52345c75c7818b8e8f24e7136df9cbd8c9d  2a5b39382f46.tar.gz
5b9d9950843777036a0d652edadef4f6e173bce128ed15e4a285e7a26215dda3  4383c1950d06.tar.gz
193926c0dd819c41d32bd95f8531bafc425d4e09fba7909a18fd3e1a5204a705  4f965a6ec7b8.tar.gz
d7ffd89f26bdfb6dfad2ea3c27e49e37a70060f7aff87a93dbebb3114aca64b1  62a514792f47.tar.gz
3684c5fed6a9e2f1164e0df20cf3d4b5194b72aa4803891dbbc26b2f433ac796  8375ff5c843e.tar.gz
b61a1950001e28e90320b390a18632d449e66524b27fae3abbbc8be88f70d2b5  a27ef0a0a8fb.tar.gz
30033a4e85ed15355fd99a485aaf2616dde53da6ce53e59cd2542e40a660610c  bc5377f5caa6.tar.gz
1efc6a2c63be65bb72618169b61853c32f8c3bd4fd2c545adc1fd993302b1408  c29f8966cbe5.tar.gz
cdcf1e9dea9104455603a645b8af8869d28e1638022e39a6e3cf47f153374f8b  c36502e961ce.tar.gz
8945d6c72aee026afe00bb7059503606757aed1f2d5c6964583119b30bf5d46c  c850e61cd98f.tar.gz
ca41d6323349a2cb8d1f19b7ff9cc7179f52dbaadce30c8f07f183b263076744  cf9b14f81f24.tar.gz
11c65893b3fad878334c6b5ab04c4f81a13e2a1c21320561cc4ffedf78174f71  dd2ed55f7ffc.tar.gz
6b879d30c9d19f1d8dd87155b25c5c5ae55bc1537f199e89fd9659b4c33a1b5d  e0c77a8a6d3e.tar.gz
f7daefce528e13c6631276eac310ba50df2621eed3473bbce89b72cabcbf1873  ef8e08bbb154.tar.gz
```

data/sample-images.txt links each sample to its archive.
Its first column is the target image digest that the FROM line of a Dockerfile.case pins.
Its second column is the image ID of the sample image as it was built.
The first 12 hex of that image ID name the archive.
start-sample.sh reads only these two columns.

## Licences

LICENSE holds the MIT licence.
Third-party programs and data keep their licences.
THIRD_PARTY.md lists the source and the licence of each target program and dataset.
Each code context in data/code-contexts/ quotes code under the licence of its source project.
The BigCloneBench clone pairs are under CC BY-NC 4.0, for non-commercial use only.
