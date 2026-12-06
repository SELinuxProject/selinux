# Go replacement of the Python semanage (see README.md).

# Installation directories.
PREFIX ?= /usr
SBINDIR ?= $(PREFIX)/sbin
MANDIR ?= $(PREFIX)/share/man
BASHCOMPLETIONDIR ?= $(PREFIX)/share/bash-completion/completions

GO ?= go
GOBUILDFLAGS ?= -trimpath -buildmode=pie
# The man pages and the bash completion are shared with the Python
# tool: the command line is the same.
SEMANAGE_DOCDIR = ../python/semanage

SOURCES = go.mod $(shell find . -name '*.go' ! -name '*_test.go')

all: semanage

semanage: $(SOURCES)
	$(GO) build $(GOBUILDFLAGS) -o $@ ./cmd/semanage

install: all
	-mkdir -p $(DESTDIR)$(SBINDIR) $(DESTDIR)$(MANDIR)/man8 $(DESTDIR)$(BASHCOMPLETIONDIR)
	install -m 755 semanage $(DESTDIR)$(SBINDIR)/semanage
	install -m 644 $(SEMANAGE_DOCDIR)/*.8 $(DESTDIR)$(MANDIR)/man8
	install -m 644 $(SEMANAGE_DOCDIR)/semanage-bash-completion.sh $(DESTDIR)$(BASHCOMPLETIONDIR)/semanage

test:
	$(GO) vet ./...
	$(GO) test ./...

clean:
	rm -f semanage

.PHONY: all install test clean
