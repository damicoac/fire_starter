// genopenapi regenerates the committed OpenAPI contract files from the
// compile-time wire types (src/api/openapi.go). Run from the repo root:
//
//	go run ./cmd/genopenapi            # writes openapi.json and openapi.yaml
//	go run ./cmd/genopenapi -yaml      # writes only openapi.yaml
//	go run ./cmd/genopenapi -json      # writes only openapi.json
//
// The committed openapi.yaml is lockstep-tested against api.OpenAPISpec()
// (src/api/openapi_test.go); if that test fails, re-run this generator.
package main

import (
	"flag"
	"fmt"
	"os"

	"fire_starter/src/api"
)

func main() {
	yamlFlag := flag.Bool("yaml", false, "write only openapi.yaml")
	jsonFlag := flag.Bool("json", false, "write only openapi.json")
	flag.Parse()

	if err := write("openapi.json", api.OpenAPISpec, !*yamlFlag); err != nil {
		fail("openapi.json", err)
	}
	if err := write("openapi.yaml", api.OpenAPISpecYAML, !*jsonFlag); err != nil {
		fail("openapi.yaml", err)
	}
}

// write renders one format via the given spec function into path; writeOnly
// gates it so the flag pair selects a single format.
func write(path string, spec func() ([]byte, error), writeOnly bool) error {
	if !writeOnly {
		return nil
	}
	b, err := spec()
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func fail(name string, err error) {
	fmt.Fprintf(os.Stderr, "genopenapi: %s: %v\n", name, err)
	os.Exit(1)
}
