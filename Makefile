BINARY := netfix
INSTALL_DIR := /usr/local/bin
WAILS := $(shell which wails 2>/dev/null || echo $(HOME)/go/bin/wails)

.PHONY: build build-win build-app build-app-win dmg test install clean

build:
	go build -o bin/$(BINARY) ./cmd/netfix

build-win:
	GOOS=windows GOARCH=amd64 go build -o bin/$(BINARY).exe ./cmd/netfix

build-app:
	rm -rf build/bin/NetFix.app
	$(WAILS) build
	./scripts/fix-mac-icon.sh build/appicon.png build/bin/NetFix.app

dmg: build-app
	./scripts/make-dmg.sh build/bin/NetFix.app build/bin/NetFix-macOS-arm64.dmg NetFix

build-app-win:
	$(WAILS) build -platform windows/amd64

test:
	go test -v ./...

install: build
	install -m 0755 bin/$(BINARY) $(INSTALL_DIR)/$(BINARY)

clean:
	rm -rf bin build/bin
