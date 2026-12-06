# Developer shortcuts for the whole repository. Each platform folder has its
# own Makefile (or Pester command) with the same targets CI runs.

.PHONY: help check linux linux-container macos windows shared

help:
	@echo "make linux            ShellCheck, shfmt and Bats for the Linux auditor (Linux host)"
	@echo "make linux-container  Bats + full Linux audit in an Ubuntu container (needs Docker)"
	@echo "make macos            ShellCheck and Bats for the macOS auditor (Mac host)"
	@echo "make windows          PSScriptAnalyzer and Pester for the Windows auditor (needs pwsh)"
	@echo "make shared           Compile the shared output validator"

check: shared linux

linux:
	$(MAKE) -C linux check

linux-container:
	$(MAKE) -C linux container

macos:
	$(MAKE) -C macos check

windows:
	cd windows && pwsh -NoProfile -Command "$$r = @(foreach ($$d in 'scripts', 'examples', 'tests') { Invoke-ScriptAnalyzer -Path $$d -Recurse -Settings ./PSScriptAnalyzerSettings.psd1 }); $$r; if ($$r.Count) { exit 1 }; Invoke-Pester -Path tests -CI"

shared:
	python3 -m py_compile shared/tools/validate-output.py
