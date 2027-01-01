BINARY := h2u
LDFLAGS := -s -w

.PHONY: build build-arm64 build-mipsel build-windows release test clean

build:
	go build -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/h2u

build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-arm64 ./cmd/h2u

build-mipsel:
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-linux-mipsel ./cmd/h2u

build-windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY)-windows-amd64.exe ./cmd/h2u

release: build build-arm64 build-mipsel build-windows
	cd bin && sha256sum $(BINARY) $(BINARY)-linux-arm64 $(BINARY)-linux-mipsel $(BINARY)-windows-amd64.exe > SHA256SUMS

test:
	go test -v -race ./...

clean:
	rm -rf bin
