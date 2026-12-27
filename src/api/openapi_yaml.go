package api

import (
	"sync"

	"gopkg.in/yaml.v3"
)

// The YAML mirror of the OpenAPI document shares the JSON builder and is
// marshaled at most once per process. Serve-side routes use the JSON form;
// the YAML form exists for codegen/interop tools that prefer it
// (cmd/genopenapi writes the committed openapi.yaml from here).
var (
	openapiYAMLOnce   sync.Once
	openapiYAMLCached []byte
	openapiYAMLErr    error
)

// OpenAPISpecYAML returns the same contract as OpenAPISpec, marshaled as
// YAML (gopkg.in/yaml.v3 sorts map keys, so the output is deterministic and
// regenerating with cmd/genopenapi produces stable diffs).
func OpenAPISpecYAML() ([]byte, error) {
	openapiYAMLOnce.Do(func() {
		openapiYAMLCached, openapiYAMLErr = yaml.Marshal(buildOpenAPIDoc())
	})
	return openapiYAMLCached, openapiYAMLErr
}
