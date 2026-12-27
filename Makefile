SHELL := /bin/sh
PYTHON ?= python3
FIRMWARE ?=
OUT_DIR ?= build

.PHONY: help test guard fetch extract build verify integration clean

help:
	@printf '%s\n' \
	  'Targets:' \
	  '  help        Show this help' \
	  '  test        Run synthetic unit tests (no firmware/network needed)' \
	  '  guard       Run check_no_firmware.py over repository files' \
	  '  fetch       Verify/download official ZIP and extract outer .bin' \
	  '              (use FIRMWARE=/local/official.zip to avoid network)' \
	  '  extract     Validate outer image and write build/elite.bin' \
	  '  build       Build patched inner and outer images under build/' \
	  '  verify      Verify built images offline (headers/disasm/emulation)' \
	  '  integration fetch + extract + build + verify with real stock image' \
	  '  clean       Remove ignored/generated build/ cache/ dist/ out/ dirs' \
	  '' \
	  'Variables: PYTHON (default python3), FIRMWARE (local official ZIP),' \
	  '           OUT_DIR (default build)'

test:
	$(PYTHON) -m unittest discover -s tests -v

guard:
	$(PYTHON) scripts/check_no_firmware.py

fetch:
	$(PYTHON) scripts/fetch_firmware.py $(if $(FIRMWARE),--firmware "$(FIRMWARE)",)

extract:
	$(PYTHON) scripts/extract_image.py

build:
	$(PYTHON) scripts/build_patch.py --out-dir "$(OUT_DIR)"

verify:
	$(PYTHON) scripts/verify_patch.py

integration: fetch extract build verify

clean:
	rm -rf build cache dist out
