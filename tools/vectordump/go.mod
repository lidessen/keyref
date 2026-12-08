module github.com/lidessen/keyref/tools/vectordump

go 1.26.0

require (
	github.com/cloudflare/circl v1.6.5
	github.com/lidessen/keyref/proto v0.0.0
)

require (
	golang.org/x/crypto v0.60.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace github.com/lidessen/keyref/proto => ../../proto
