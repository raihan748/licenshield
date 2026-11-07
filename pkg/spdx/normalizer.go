package spdx

import (
	"strings"
)

var aliasMap = map[string]string{
	"apache 2":                              "Apache-2.0",
	"apache 2.0":                            "Apache-2.0",
	"apache-2":                              "Apache-2.0",
	"apache-2.0":                            "Apache-2.0",
	"apache license 2.0":                    "Apache-2.0",
	"apache license, version 2.0":           "Apache-2.0",
	"apache v2":                             "Apache-2.0",
	"apache v2.0":                           "Apache-2.0",
	"asl 2.0":                               "Apache-2.0",
	"apache 1.1":                            "Apache-1.1",
	"mit":                                   "MIT",
	"mit license":                           "MIT",
	"the mit license":                       "MIT",
	"bsd 2-clause":                          "BSD-2-Clause",
	"bsd 2-clause license":                  "BSD-2-Clause",
	"bsd-2-clause":                          "BSD-2-Clause",
	"bsd-2":                                 "BSD-2-Clause",
	"simplified bsd":                        "BSD-2-Clause",
	"bsd 3-clause":                          "BSD-3-Clause",
	"bsd 3-clause license":                  "BSD-3-Clause",
	"bsd-3-clause":                          "BSD-3-Clause",
	"bsd-3":                                 "BSD-3-Clause",
	"new bsd":                               "BSD-3-Clause",
	"revised bsd":                           "BSD-3-Clause",
	"isc":                                   "ISC",
	"isc license":                           "ISC",
	"0bsd":                                  "0BSD",
	"bsd-0-clause":                          "0BSD",
	"unlicense":                             "Unlicense",
	"the unlicense":                         "Unlicense",
	"cc0":                                   "CC0-1.0",
	"cc0-1.0":                               "CC0-1.0",
	"cc0 1.0":                               "CC0-1.0",
	"public domain":                         "CC0-1.0",
	"zlib":                                  "Zlib",
	"zlib license":                          "Zlib",
	"python":                                "Python-2.0",
	"python-2.0":                            "Python-2.0",
	"psf":                                   "Python-2.0",
	"python software foundation":            "Python-2.0",
	"python software foundation license":    "Python-2.0",
	"blueoak-1.0.0":                         "BlueOak-1.0.0",
	"postgresql":                            "PostgreSQL",
	"openssl":                               "OpenSSL",
	"artistic-2.0":                          "Artistic-2.0",

	// Weak copyleft
	"lgpl-2.0":                              "LGPL-2.0-only",
	"lgpl-2.0-only":                         "LGPL-2.0-only",
	"lgplv2":                                "LGPL-2.0-only",
	"lgpl-2.0-or-later":                     "LGPL-2.0-or-later",
	"lgplv2+":                               "LGPL-2.0-or-later",
	"lgpl-2.1":                              "LGPL-2.1-only",
	"lgpl-2.1-only":                         "LGPL-2.1-only",
	"lgplv2.1":                              "LGPL-2.1-only",
	"lgpl-2.1-or-later":                     "LGPL-2.1-or-later",
	"lgplv2.1+":                             "LGPL-2.1-or-later",
	"lgpl-3.0":                              "LGPL-3.0-only",
	"lgpl-3.0-only":                         "LGPL-3.0-only",
	"lgplv3":                                "LGPL-3.0-only",
	"lgpl-3.0-or-later":                     "LGPL-3.0-or-later",
	"lgplv3+":                               "LGPL-3.0-or-later",
	"mpl-2.0":                               "MPL-2.0",
	"mpl 2.0":                               "MPL-2.0",
	"mozilla public license 2.0":            "MPL-2.0",
	"mpl-1.1":                               "MPL-1.1",
	"epl-1.0":                               "EPL-1.0",
	"epl-2.0":                               "EPL-2.0",
	"cddl-1.0":                              "CDDL-1.0",
	"cddl-1.1":                              "CDDL-1.1",

	// Strong copyleft
	"gpl-2.0":                               "GPL-2.0-only",
	"gpl-2.0-only":                          "GPL-2.0-only",
	"gplv2":                                 "GPL-2.0-only",
	"gpl-2.0-or-later":                      "GPL-2.0-or-later",
	"gplv2+":                                "GPL-2.0-or-later",
	"gpl-3.0":                               "GPL-3.0-only",
	"gpl-3.0-only":                          "GPL-3.0-only",
	"gplv3":                                 "GPL-3.0-only",
	"gpl-3.0-or-later":                      "GPL-3.0-or-later",
	"gplv3+":                                "GPL-3.0-or-later",
	"eupl-1.1":                              "EUPL-1.1",
	"eupl-1.2":                              "EUPL-1.2",
	"osl-3.0":                               "OSL-3.0",

	// Network / Viral copyleft
	"agpl-3.0":                              "AGPL-3.0-only",
	"agpl-3.0-only":                         "AGPL-3.0-only",
	"agplv3":                                "AGPL-3.0-only",
	"agpl-3.0-or-later":                     "AGPL-3.0-or-later",
	"agplv3+":                               "AGPL-3.0-or-later",
	"agpl-1.0-only":                         "AGPL-1.0-only",
	"sspl-1.0":                              "SSPL-1.0",
	"sspl":                                  "SSPL-1.0",

	// Unlicensed / Proprietary
	"unlicensed":                            "UNLICENSED",
	"proprietary":                           "UNLICENSED",
	"all rights reserved":                   "UNLICENSED",
	"commercial":                            "UNLICENSED",
}

// NormalizeSPDX normalizes a raw license string to a canonical SPDX ID or clean expression.
func NormalizeSPDX(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "UNKNOWN"
	}

	// Exact match check first
	if _, exists := BuiltInLicenses[raw]; exists {
		return raw
	}

	// If compound expression (contains OR, AND, WITH, or parens), delegate to expression normalizer
	upper := strings.ToUpper(raw)
	if strings.Contains(upper, " OR ") || strings.Contains(upper, " AND ") || strings.Contains(upper, " WITH ") || strings.Contains(raw, "(") || strings.Contains(raw, "/") {
		return NormalizeExpression(raw)
	}

	clean := cleanToken(raw)
	if id, exists := aliasMap[clean]; exists {
		return id
	}

	// Try without trailing versions/punctuation
	for alias, id := range aliasMap {
		if strings.EqualFold(alias, raw) {
			return id
		}
	}

	return raw
}

func cleanToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "the ")
	s = strings.TrimSuffix(s, " license")
	s = strings.TrimSuffix(s, " version")
	s = strings.TrimSpace(s)
	return s
}
