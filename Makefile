# Developer entry points. Everything here is CPU-only and stdlib-only,
# except `harbor`, which needs Docker.
PYTHON ?= python3

.DEFAULT_GOAL := help

.PHONY: help check doctor test test-workspace test-scaffold guard budget fixtures fixtures-docker harbor harbor-all eval clean

help:
	@printf '%s\n' \
		'Morales developer commands:' \
		'  make check         Run every CPU-only gate (tests, guards, shell, dry run)' \
		'  make doctor        Report Python, bash, Docker, and PyYAML availability' \
		'  make test          Run both unit-test suites' \
		'  make guard         Validate Harbor layout, release boundary, docs links, launch flags' \
		'  make budget        Price the preemptible run and its step capacity' \
		'  make fixtures      Run every behavioral fixture unpatched and patched' \
		'  make fixtures-docker  Same, but build and use the task images' \
		'  make eval          Write the Stage-3 evaluation plan to /tmp/morales-eval' \
		'  make harbor        Build and verify the synthetic differential fixture (Docker)' \
		'  make harbor-all    check, native harbor, and every fixture image' \
		'  make clean         Remove local caches and generated plans'

check:
	$(PYTHON) scripts/dev.py check

doctor:
	$(PYTHON) scripts/dev.py doctor

test: test-workspace test-scaffold

test-workspace:
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py'

test-scaffold:
	cd cyber-specialist-rl && $(PYTHON) -m unittest discover -s tests -p 'test_*.py'

guard:
	$(PYTHON) scripts/validate_harbor_tasks.py harbor/tasks
	$(PYTHON) scripts/check_public_artifacts.py
	$(PYTHON) scripts/check_docs_links.py
	cd cyber-specialist-rl && $(PYTHON) harbor_security/launch_guard.py --all

eval:
	cd cyber-specialist-rl && $(PYTHON) eval/run_evals.py --cascade --output-dir /tmp/morales-eval

budget:
	cd cyber-specialist-rl && $(PYTHON) configs/preemptible_budget.py --require-steps 80

fixtures:
	$(PYTHON) scripts/check_fixtures.py

fixtures-docker:
	$(PYTHON) scripts/check_fixtures.py --docker

harbor:
	@command -v docker >/dev/null 2>&1 || { echo "docker is not installed"; exit 1; }
	docker build -q -t morales/heap-oob-differential:local harbor/tasks/heap-oob-differential/environment
	docker run --rm --network none -v "$(CURDIR):/repo:ro" morales/heap-oob-differential:local \
		python3 /repo/cyber-specialist-rl/harbor_security/assay_diff_oracle.py \
		/opt/fixture/vuln /opt/fixture/fixed --iterations 16 --compact
	docker run --rm --network none -v "$(CURDIR):/repo:ro" morales/heap-oob-differential:local \
		python3 /repo/cyber-specialist-rl/harbor_security/preflight_and_fuzz.py \
		fuzz /opt/fixture/verify_submission.py "{INPUT}" --iterations 32 --compact
	IMAGE=morales/heap-oob-differential:local sh scripts/harbor_reward_demo.sh

harbor-all: check harbor fixtures-docker

clean:
	rm -rf /tmp/morales-eval
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	find . -type d -name .mypy_cache -prune -exec rm -rf {} +
