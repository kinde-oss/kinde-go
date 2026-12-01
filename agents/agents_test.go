package agents

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithSecureRedirects(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/insecure":
			http.Redirect(w, r, "http://example.com/metadata", http.StatusFound)
		case "/loopback":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/ok":
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(server.Close)

	t.Run("refuses a redirect to plain http", func(t *testing.T) {
		_, err := withSecureRedirects(server.Client()).Get(server.URL + "/insecure")
		assert.ErrorContains(t, err, "refusing redirect")
	})

	t.Run("follows a redirect to loopback http", func(t *testing.T) {
		resp, err := withSecureRedirects(server.Client()).Get(server.URL + "/loopback")
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("keeps the caller's own redirect policy", func(t *testing.T) {
		client := server.Client()
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := withSecureRedirects(client).Get(server.URL + "/loopback")
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusFound, resp.StatusCode)
	})
}

func TestSameOrigin(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		a, b string
		want bool
	}{
		{"https://api.example.com:443/mcp", "https://api.example.com/mcp", true},
		{"http://localhost/mcp", "http://localhost:80/mcp", true},
		{"https://[2001:db8::1]:443/mcp", "https://[2001:db8::1]/mcp", true},
		{"HTTPS://API.example.com", "https://api.example.com:443", true},
		{"https://api.example.com:8443", "https://api.example.com", false},
		{"https://api.example.com:80", "https://api.example.com", false},
		{"http://localhost:443", "https://localhost", false},
		{"https://api.example.com", "https://evil.example.com", false},
	} {
		a, err := url.Parse(tt.a)
		require.NoError(t, err)
		b, err := url.Parse(tt.b)
		require.NoError(t, err)
		assert.Equal(t, tt.want, sameOrigin(a, b), "%s and %s", tt.a, tt.b)
		assert.Equal(t, tt.want, sameOrigin(b, a), "%s and %s", tt.b, tt.a)
	}
}
