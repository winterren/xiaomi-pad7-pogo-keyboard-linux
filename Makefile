.PHONY: deps build test install verify

deps:
	bash scripts/fetch-deps.sh

build: deps
	bash scripts/build.sh

test: build
	bash scripts/build.sh --test

install: build
	sudo bash scripts/install.sh

verify:
	bash scripts/verify.sh
