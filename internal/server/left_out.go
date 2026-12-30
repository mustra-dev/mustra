package server

import (
	"context"
	"net/http"
)

// enabledLeftOut is what a save means when its body has no "enabled": the
// object the path names stays as it is, and a new one is on. The JSON zero
// value would switch it off, which a script that only renames something
// never asked for. get answers nil for an object that does not exist; the
// handler reports that itself.
func enabledLeftOut[T any](r *http.Request, get func(context.Context, string) (*T, error), enabled func(*T) bool) (bool, error) {
	id := r.PathValue("id")
	if id == "" {
		return true, nil
	}
	now, err := get(r.Context(), id)
	return now == nil || enabled(now), err
}
