package source

import "regexp"

// plainNames are tokens that contain an algorithm name but are not a use of it.
var plainNames = regexp.MustCompile(`(?i)^(x-)?content[-_]md5$`)

func plainName(word string) bool { return plainNames.MatchString(word) }
