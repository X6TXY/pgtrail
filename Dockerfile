FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pgtrail ./cmd/pgtrail

FROM alpine:3.20
RUN adduser -D -u 10001 pgtrail
USER pgtrail
COPY --from=build /pgtrail /usr/local/bin/pgtrail
ENTRYPOINT ["pgtrail"]
