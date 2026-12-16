ROOT := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
PYTHON ?= uv run --frozen python

dataset     ?=
sample      ?=
force       ?=
runs        ?=
output      ?=
model       ?=
jobs        ?=
descriptors ?=
count       ?=
seed        ?=
dry         ?=
port        ?= 8777

CURATE := cd "$(ROOT)" && $(PYTHON) -m dataset_curation --data "$(ROOT)/data" --cache "$(ROOT)/cache"

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
	@printf "\nvariables\n"
	@printf "  dataset=      a dataset name: make datasets lists the curation modules, make prepare-dataset the downloads\n"
	@printf "  sample=       one code context id, such as vul4j-10\n"
	@printf "  force=1       rebuild a code context that is already built or dropped\n"
	@printf "  runs=         a folder of run folders, which describe summarises in place of the code contexts\n"
	@printf "  output=       the folder of describe, or the report file of ablation-similarity\n"
	@printf "  model=        the model that describe asks\n"
	@printf "  jobs=         how many samples describe or describe-clones works on at once\n"
	@printf "  descriptors=  which descriptors embed and ablation-similarity join\n"
	@printf "  count= seed= dry=1\n"
	@printf "                the size and seed of the select-contexts sample; dry=1 only prints it\n"
	@printf "  port=         the port of view, 8777 by default\n"
	@printf "  PYTHON=       the Python command, uv run --frozen python by default\n"

.PHONY: datasets
datasets: ## List the datasets that have a curation module
	@cd "$(ROOT)" && $(PYTHON) -c "from dataset_curation.cli import COMMANDS; print('  ' + ' '.join(sorted(COMMANDS)))"

.PHONY: prepare-dataset
prepare-dataset: ## Download one public dataset into data/datasets/<name>/ (dataset=<name>; with no dataset, list them)
	@cd "$(ROOT)" && if [ -n "$(dataset)" ]; then $(PYTHON) -m dataset_curation.prepare $(dataset); else $(PYTHON) -m dataset_curation.prepare --list; fi

.PHONY: curate
curate: ## Write data/code-contexts/<sample>.json for one dataset (dataset=<name>, sample=<id>, force=1); needs Docker and ANTHROPIC_API_KEY
	@test -n "$(dataset)" || { echo "dataset= is required; make datasets lists the datasets" >&2; exit 1; }
	@$(CURATE) $(dataset) $(if $(sample),--sample $(sample)) $(if $(force),--force)

.PHONY: status
status: ## Print what is built, dropped and described per dataset
	@cd "$(ROOT)" && $(PYTHON) -m dataset_curation.report

.PHONY: describe
describe: ## Write data/semantic-embeddings/summaries/<sample>/ for each code context (sample=, runs=, output=, model=, jobs=); needs the claude command line
	cd "$(ROOT)" && $(PYTHON) -m semantic_embedding $(if $(sample),--sample $(sample)) \
		$(if $(runs),--runs $(runs)) $(if $(output),--output $(output)) \
		$(if $(model),--model $(model)) $(if $(jobs),--jobs $(jobs))

.PHONY: describe-ablations
describe-ablations: ## Write data/semantic-embeddings/ablations/<arm>/<run>/ for each sample of each ablation arm with an executions.jsonl; needs the claude command line
	cd "$(ROOT)" && for rows in data/ablations/*/executions.jsonl; do arm=$$(dirname $$rows); \
		$(PYTHON) -m semantic_embedding --jobs 4 --runs $$arm \
			--output data/semantic-embeddings/ablations/$$(basename $$arm) || exit 1; \
	done

.PHONY: describe-clones
describe-clones: ## Write data/semantic-embeddings/clones/<dataset>/<pair>/ with a feature summary per fragment (dataset=bcb|clcdsa, jobs=); needs the claude command line
	cd "$(ROOT)" && $(PYTHON) -m semantic_embedding.clones $(if $(dataset),--dataset $(dataset)) \
		$(if $(jobs),--jobs $(jobs))

.PHONY: embed
embed: ## Embed every summary under data/semantic-embeddings with TF-IDF and three models (descriptors=); needs OPENROUTER_API_KEY
	cd "$(ROOT)" && $(PYTHON) -m semantic_embedding.embed $(if $(descriptors),--descriptors $(descriptors))

.PHONY: select-contexts
select-contexts: ## Add code contexts to data/contexts.json, a random sample stratified by CWE (count=<n>, seed=<n>, dry=1 to only print)
	@test -n "$(count)" || { echo "count= is required" >&2; exit 1; }
	cd "$(ROOT)" && $(PYTHON) -m experiments.select_contexts --count $(count) $(if $(seed),--seed $(seed)) $(if $(dry),--dry-run)

.PHONY: ablation-similarity
ablation-similarity: ## Similarity of each ablation arm's samples to their source code context, per embedding (descriptors=, output=)
	cd "$(ROOT)" && $(PYTHON) -m experiments.ablations.similarity $(if $(descriptors),--descriptors $(descriptors)) \
		$(if $(output),--output $(output))

.PHONY: view
view: ## Serve viewer.html on http://localhost:<port>/viewer.html to browse the code contexts and their summaries (port=)
	@echo "open http://localhost:$(port)/viewer.html"
	cd "$(ROOT)" && $(PYTHON) -m http.server $(port)

.PHONY: clean
clean: ## Delete cache/ and data/datasets/, which the code writes at run time; the shipped files stay
	rm -rf "$(ROOT)/cache" "$(ROOT)/data/datasets"
