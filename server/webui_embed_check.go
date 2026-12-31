//go:build embedui

package server

import _ "embed"

// Fail the build when the static console is missing its root index.html.
// A nested webui/dist/out/index.html embeds cleanly but makes every page 404.
//
//go:embed webui/dist/index.html
var webuiIndexCheck string
