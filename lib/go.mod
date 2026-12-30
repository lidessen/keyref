module github.com/lidessen/keyref/lib

go 1.26.0

require (
	github.com/awnumar/memguard v0.23.0
	github.com/go-webauthn/webauthn v0.18.2
	github.com/lidessen/keyref/proto v0.0.0-20261113110209-c610494cd11e
	github.com/zalando/go-keyring v0.2.8
	golang.org/x/crypto v0.60.0
	golang.org/x/sys v0.50.0
	modernc.org/sqlite v1.64.0
)

// Use the checkout's wire contract even when the workspace is disabled.
replace github.com/lidessen/keyref/proto => ../proto

require (
	github.com/awnumar/memcall v0.5.0 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/fxamacker/cbor/v2 v2.9.4 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/x v0.3.1 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/pprof v0.0.0-20261207092506-5fc685c84086 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.2.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.13.1 // indirect
)
