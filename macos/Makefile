# Developer shortcuts. CI runs the same commands (.github/workflows/).
SCRIPT := scripts/mac-audit.sh
# Put the stock macOS bash 3.2 first so tests exercise what users run.
export PATH := /bin:/usr/bin:$(PATH)

.PHONY: check lint test

check: lint test

lint:
	/bin/bash -n $(SCRIPT)
	shellcheck -S style $(SCRIPT) examples/launchd/run-mac-audit.sh
	shellcheck -S warning -e SC1090,SC1091,SC2034 tests/bats/*.bats tests/bats/helpers.bash
	plutil -lint examples/launchd/com.example.mac-audit.plist

test:
	bats tests/bats
