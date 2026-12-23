// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Package ts5 embeds the ETSI TS 119 475 / ARF TS5 data-model JSON Schema, so that the registrar
// validates every submission against it whatever the working directory.
package ts5

import _ "embed"

// Schema is the content of data-model.schema.json.
//
//go:embed data-model.schema.json
var Schema []byte

// OpenAPI is the content of openapi.yml, the description of the TS5 API.
//
//go:embed openapi.yml
var OpenAPI []byte
