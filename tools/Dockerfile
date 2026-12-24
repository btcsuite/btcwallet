FROM golang:1.27.3-alpine

ENV GOFLAGS="-buildvcs=false"

RUN apk update && apk add --no-cache git bash protobuf-dev

WORKDIR /build

COPY tools/go.mod tools/go.sum ./

RUN go install -trimpath \
    github.com/golangci/golangci-lint/v2/cmd/golangci-lint \
    github.com/rinchsan/gosimports/cmd/gosimports \
    github.com/sqlc-dev/sqlc/cmd/sqlc \
    github.com/yoheimuta/protolint/cmd/protolint \
    && (cd /tmp && go install -trimpath github.com/golang/protobuf/protoc-gen-go@v1.4.3) \
    && rm -rf /go/pkg/mod \
    && rm -rf /root/.cache/go-build \
    && rm -rf /go/src \
    && rm -rf /tmp/*

RUN chmod -R 777 /build \
    && git config --system --add safe.directory /build
