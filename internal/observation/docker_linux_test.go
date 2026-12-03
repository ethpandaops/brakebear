//go:build linux

package observation

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/docker/docker/client"
)

const fixtureImageID = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type fakeContainer struct {
	id, name, mode string
	pid            func() int
	image          map[string]any
}

func fakeDocker(t *testing.T, containers ...fakeContainer) *client.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var value any
		for _, c := range containers {
			switch {
			case strings.HasSuffix(r.URL.Path, "/containers/json"):
				list, _ := value.([]map[string]any)
				list = append(list, map[string]any{"Id": c.id, "Names": []string{"/" + c.name}})
				value = list
			case strings.Contains(r.URL.Path, "/containers/"+c.id+"/"):
				value = map[string]any{
					"Id": c.id, "Name": "/" + c.name, "Image": fixtureImageID,
					"State":      map[string]any{"Pid": c.pid(), "StartedAt": "2026-12-01T00:00:00Z"},
					"Config":     map[string]any{"Image": "fixture:mutable", "Env": []string{"SECRET=do-not-export"}},
					"HostConfig": map[string]any{"NetworkMode": c.mode},
				}
			case strings.Contains(r.URL.Path, "/images/") && c.image != nil:
				value = c.image
			}
		}
		if value == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if err := json.NewEncoder(w).Encode(value); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	cli, err := client.NewClientWithOpts(client.WithHost(server.URL), client.WithVersion("1.51"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}
