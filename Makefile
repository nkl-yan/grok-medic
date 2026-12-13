.PHONY: test audit sarif demo rules

test:
	python3 -m unittest discover -v

audit:
	python3 -m grok_medic audit --fail-on moderate

sarif:
	python3 -m grok_medic audit --patch examples/risky_pr.patch --format sarif

rules:
	python3 -m grok_medic rules

demo:
	python3 -m grok_medic diagnose examples/flaky_retry_vitest.log --offline
	@echo ""
	python3 -m grok_medic task examples/junit_report.xml --offline
