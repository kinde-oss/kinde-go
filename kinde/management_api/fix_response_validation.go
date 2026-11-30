//go:build ignore
// +build ignore

package main

// This tool patches the generated oas_response_decoders_gen.go file so the
// client does not validate response bodies. ogen validates every decoded
// response against the spec, so a value the spec does not list yet, such as
// a new application type, makes the whole call fail even though the request
// succeeded. A client should tolerate values a newer server adds; request
// validation is left in place.

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"regexp"
)

const targetFile = "oas_response_decoders_gen.go"

var validationBlock = regexp.MustCompile(`(?m)^[ \t]*// Validate response\.\n[ \t]*if err := func\(\) error \{\n[ \t]*if err := response\.Validate\(\); err != nil \{\n[ \t]*return err\n[ \t]*\}\n[ \t]*return nil\n[ \t]*\}\(\); err != nil \{\n[ \t]*return res, errors\.Wrap\(err, "validate"\)\n[ \t]*\}\n`)

func main() {
	fmt.Println("Patching oas_response_decoders_gen.go to skip response validation...")

	content, err := os.ReadFile(targetFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", targetFile, err)
		os.Exit(1)
	}

	matches := len(validationBlock.FindAll(content, -1))
	patched := validationBlock.ReplaceAll(content, nil)

	// Tripwire: fail generation if ogen changes the block's shape and any
	// response validation survives.
	if bytes.Contains(patched, []byte("response.Validate()")) {
		fmt.Fprintln(os.Stderr, "Error: response validation remains after patching; update the pattern in fix_response_validation.go")
		os.Exit(1)
	}

	formatted, err := format.Source(patched)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error formatting patched %s: %v\n", targetFile, err)
		os.Exit(1)
	}

	if err := os.WriteFile(targetFile, formatted, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing %s: %v\n", targetFile, err)
		os.Exit(1)
	}

	fmt.Printf("✅ Removed %d response validation block(s)\n", matches)
}
