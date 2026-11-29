package management_api

// ogen stays on v1.14.0, both here and in go.mod. Later versions (checked up
// to v1.24.0) refuse the connection options oneOf, whose OAuth variant has no
// field of its own, and fail generation outright; v1.14.0 maps it to a
// default variant that fix_oneof.go then makes fail closed. Keep the two
// versions the same: bumping go.mod alone leaves v1.14.0 code running on a
// newer runtime.
//go:generate go run github.com/ogen-go/ogen/cmd/ogen@v1.14.0 --target . -package management_api --clean https://api-spec.kinde.com/kinde-management-api-spec.yaml
//go:generate go run fix_optstring.go
//go:generate go run fix_oneof.go
//go:generate go run fix_response_validation.go
