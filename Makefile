# SPDX-FileCopyrightText: 2026 Philip Eklöf
#
# SPDX-License-Identifier: Apache-2.0

VERSION ?= $(shell git describe --tags --always --dirty --match 'v*' 2>/dev/null)
MD2MAN ?= go-md2man
MANPAGE := build/man/apk-piv-sign.1
# The man page's date: MAN_DATE if set, or its source's last commit date.
man_date = $(or $(MAN_DATE),$(shell git log -1 --format=%cs -- $(1) 2>/dev/null))

.PHONY: all build man test race vet check clean

all: build

# Pass the version through the environment, so the shell does not parse it.
build: export APK_PIV_SIGN_VERSION = $(VERSION)
build:
	go build -trimpath -ldflags="-s -w -X pxy.se/go/apk-piv-sign/internal/sign.version=$$APK_PIV_SIGN_VERSION" -o build/ ./cmd/apk-piv-sign

man: $(MANPAGE)

# The title line of the Markdown has an empty date, which is filled in here.
# doc/scripts/man.sed keeps options typeable in UTF-8 output.
$(MANPAGE): doc/apk-piv-sign.1.md doc/scripts/man.sed Makefile
	mkdir -p $(@D)
	sed '/^apk-piv-sign 1 ""/s/""/"$(call man_date,$<)"/' $< > $@.md
	$(MD2MAN) -in $@.md -out $@
	rm $@.md
	sed -E -i -f doc/scripts/man.sed $@

test:
	go test -count=1 ./...

race:
	go test -count=1 -race ./...

vet:
	go vet ./...
	staticcheck ./...

check: vet test race
	@files=$$(gofmt -l .) || exit 1; \
		if [ -n "$$files" ]; then echo "$$files"; exit 1; fi
	@awk 'length > 80 && !/http/ { print FILENAME ":" FNR; bad = 1 } \
		END { exit bad }' $$(git ls-files '*.md')
	reuse lint -q

# Leave any APKs in the build directory alone.
clean:
	rm -f build/apk-piv-sign $(MANPAGE)
