package agents

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

const testCIMDURL = "https://agent.example.com/oauth/client-metadata.json"

// fakeServer is a protected MCP resource and a Kinde-like scoped authorization server on one origin.
type fakeServer struct {
	t      *testing.T
	server *httptest.Server
	issuer string

	mu                 sync.Mutex
	paths              []string
	omitResourceMeta   bool
	prmResource        string // overrides the PRM resource
	metadata           map[string]any
	registrations      int
	registerAuthMethod string
	authorizations     []url.Values
	browserState       string // overrides the state the fake browser returns
	tokenForms         []url.Values
	tokenBasicAuth     []string
	tokenErrors        []string // returned by the next token calls, in order
	refreshCalls       int
	refreshDelay       time.Duration
	rotateRefresh      bool
	issued             int
	validTokens        map[string]bool
	revocations        []url.Values
	redirectTo         string // where /redirect sends a 307
	revokeStatus       int    // overrides the revocation endpoint's 200
	rejectAll          bool   // the resource rejects every token
	holdUnauthorized   bool   // the resource's 401 bodies stay open until the client closes them
	noRefreshToken     bool   // token responses carry no refresh_token
	omitScope          bool   // token responses carry no scope
	expiresIn          int    // overrides the 86400-second lifetime
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	f := &fakeServer{t: t, validTokens: map[string]bool{}, registerAuthMethod: "client_secret_post"}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	f.issuer = f.server.URL + "/oauth2/agents/" + testAppID
	f.metadata = map[string]any{
		"issuer":                                f.issuer,
		"authorization_endpoint":                f.issuer + "/authorize",
		"token_endpoint":                        f.issuer + "/token",
		"registration_endpoint":                 f.issuer + "/register",
		"revocation_endpoint":                   f.issuer + "/revoke",
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"offline", "profile", "email"},
		"client_id_metadata_document_supported": true,
	}
	return f
}

func (f *fakeServer) resourceURL() string { return f.server.URL + "/mcp" }

func (f *fakeServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.URL.Path)
	prmURL := f.server.URL + "/.well-known/oauth-protected-resource/mcp"

	switch r.URL.Path {
	case "/mcp", "/mcp/tools":
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if ok && f.validTokens[token] && !f.rejectAll {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
			return
		}
		if !f.omitResourceMeta {
			w.Header().Set("WWW-Authenticate", buildBearerChallenge([2]string{"resource_metadata", prmURL}))
		}
		w.WriteHeader(http.StatusUnauthorized)
		if f.holdUnauthorized {
			f.mu.Unlock()
			_, _ = io.Copy(io.Discard, r.Body) // the server only notices the client closing after this
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			f.mu.Lock()
		}
	case "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource":
		resource := f.resourceURL()
		if f.prmResource != "" {
			resource = f.prmResource
		}
		writeJSON(w, http.StatusOK, ProtectedResourceMetadata{Resource: resource, AuthorizationServers: []string{f.issuer}})
	case "/.well-known/oauth-authorization-server/oauth2/agents/" + testAppID:
		writeJSON(w, http.StatusOK, f.metadata)
	case "/oauth2/agents/" + testAppID + "/register":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		assert.Equal(f.t, "none", body["token_endpoint_auth_method"])
		assert.NotContains(f.t, body, "scope")
		f.registrations++
		writeJSON(w, http.StatusCreated, map[string]any{
			"client_id":                  fmt.Sprintf("dcr-client-%d", f.registrations),
			"client_secret":              fmt.Sprintf("dcr-secret-%d", f.registrations),
			"client_secret_expires_at":   time.Now().Add(30 * 24 * time.Hour).Unix(),
			"token_endpoint_auth_method": f.registerAuthMethod,
			"redirect_uris":              body["redirect_uris"],
		})
	case "/oauth2/agents/" + testAppID + "/token":
		f.token(w, r)
	case "/redirect", "/mcp/redirect":
		http.Redirect(w, r, f.redirectTo, http.StatusTemporaryRedirect)
	case "/oauth2/agents/" + testAppID + "/revoke":
		_ = r.ParseForm()
		f.revocations = append(f.revocations, r.PostForm)
		if f.revokeStatus != 0 {
			writeJSON(w, f.revokeStatus, oauthErrorBody{Error: "invalid_client"})
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeServer) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	form := r.PostForm
	f.tokenForms = append(f.tokenForms, form)
	f.tokenBasicAuth = append(f.tokenBasicAuth, r.Header.Get("Authorization"))
	if len(f.tokenErrors) > 0 {
		code := f.tokenErrors[0]
		f.tokenErrors = f.tokenErrors[1:]
		writeJSON(w, http.StatusBadRequest, oauthErrorBody{Error: code})
		return
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		last := f.authorizations[len(f.authorizations)-1]
		if oauth2.S256ChallengeFromVerifier(form.Get("code_verifier")) != last.Get("code_challenge") {
			writeJSON(w, http.StatusBadRequest, oauthErrorBody{Error: "invalid_grant", ErrorDescription: "PKCE mismatch"})
			return
		}
		if form.Get("redirect_uri") != last.Get("redirect_uri") {
			writeJSON(w, http.StatusBadRequest, oauthErrorBody{Error: "invalid_grant", ErrorDescription: "redirect_uri mismatch"})
			return
		}
		writeJSON(w, http.StatusOK, f.issueLocked("rt-1"))
	case "refresh_token":
		f.refreshCalls++
		delay := f.refreshDelay
		f.mu.Unlock()
		time.Sleep(delay)
		f.mu.Lock()
		resp := f.issueLocked("")
		if f.rotateRefresh {
			resp["refresh_token"] = fmt.Sprintf("rt-rotated-%d", f.refreshCalls)
		}
		writeJSON(w, http.StatusOK, resp)
	default:
		writeJSON(w, http.StatusBadRequest, oauthErrorBody{Error: "unsupported_grant_type"})
	}
}

func (f *fakeServer) issueLocked(refreshToken string) map[string]any {
	f.issued++
	token := fmt.Sprintf("at-%d", f.issued)
	f.validTokens[token] = true
	expiresIn := 86400
	if f.expiresIn != 0 {
		expiresIn = f.expiresIn
	}
	resp := map[string]any{"access_token": token, "token_type": "bearer", "expires_in": expiresIn, "scope": "offline"}
	if f.omitScope {
		delete(resp, "scope")
	}
	if refreshToken != "" && !f.noRefreshToken {
		resp["refresh_token"] = refreshToken
	}
	return resp
}

// browser plays the user's browser: it records the authorize request and follows the redirect.
func (f *fakeServer) browser(authURL string) error {
	u, err := url.Parse(authURL)
	if err != nil {
		return err
	}
	q := u.Query()
	f.mu.Lock()
	f.authorizations = append(f.authorizations, q)
	state := q.Get("state")
	if f.browserState != "" {
		state = f.browserState
	}
	f.mu.Unlock()

	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		return err
	}
	redirect.RawQuery = url.Values{"code": {"code-1"}, "state": {state}, "iss": {f.issuer}}.Encode()
	resp, err := http.Get(redirect.String())
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (f *fakeServer) newClient(t *testing.T, cfg AgentClientConfig) *KindeAgentClient {
	t.Helper()
	cfg.ResourceURL = f.resourceURL()
	if cfg.OpenBrowser == nil {
		cfg.OpenBrowser = f.browser
	}
	client, err := NewKindeAgentClient(cfg)
	require.NoError(t, err)
	return client
}

func (f *fakeServer) locked(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func freeLoopbackRedirect(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return fmt.Sprintf("http://127.0.0.1:%d/callback", port)
}

func TestAgentClientDiscovery(t *testing.T) {
	t.Parallel()

	t.Run("uses resource_metadata and the path-inserted AS metadata URL", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			assert.Equal(t, []string{
				"/mcp",
				"/.well-known/oauth-protected-resource/mcp",
				"/.well-known/oauth-authorization-server/oauth2/agents/" + testAppID,
			}, f.paths[:3], "no request to <issuer>/.well-known/... first")
			for _, p := range f.paths {
				assert.False(t, strings.HasPrefix(p, "/oauth2/") && !strings.HasPrefix(p, "/oauth2/agents/"), "shared endpoint %s used", p)
			}
		})
	})

	t.Run("falls back to the well-known PRM without resource_metadata", func(t *testing.T) {
		f := newFakeServer(t)
		f.omitResourceMeta = true
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { assert.Equal(t, "/.well-known/oauth-protected-resource/mcp", f.paths[1]) })
	})

	t.Run("accepts a PRM for a parent path and sends its resource", func(t *testing.T) {
		f := newFakeServer(t)
		f.prmResource = f.server.URL + "/"
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { f.validTokens = map[string]bool{} })
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		f.locked(func() {
			assert.Equal(t, f.prmResource, f.authorizations[0].Get("resource"))
			require.Len(t, f.tokenForms, 2)
			assert.Equal(t, f.prmResource, f.tokenForms[0].Get("resource"), "code exchange")
			assert.Equal(t, f.prmResource, f.tokenForms[1].Get("resource"), "refresh")
		})
	})

	t.Run("doesn't wait for the resource's response body to end", func(t *testing.T) {
		f := newFakeServer(t)
		f.holdUnauthorized = true
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		require.NoError(t, f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL}).Connect(ctx))
	})

	t.Run("aborts on a PRM for another origin or path", func(t *testing.T) {
		for _, resource := range []string{"https://other.example.com/mcp", "SERVER/other"} {
			f := newFakeServer(t)
			f.prmResource = strings.Replace(resource, "SERVER", f.server.URL, 1)
			client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
			err := client.Connect(t.Context())
			assert.ErrorContains(t, err, "protected resource metadata is for")
		}
	})

	t.Run("aborts on an issuer mismatch", func(t *testing.T) {
		f := newFakeServer(t)
		f.metadata["issuer"] = f.server.URL
		err := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL}).Connect(t.Context())
		assert.ErrorContains(t, err, "does not match")
	})

	t.Run("aborts without S256", func(t *testing.T) {
		f := newFakeServer(t)
		delete(f.metadata, "code_challenge_methods_supported")
		err := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL}).Connect(t.Context())
		assert.ErrorContains(t, err, "S256")
	})

	t.Run("refuses an insecure resource URL", func(t *testing.T) {
		_, err := NewKindeAgentClient(AgentClientConfig{ResourceURL: "http://api.example.com/mcp"})
		assert.Error(t, err)
	})
}

func TestAgentClientIdentity(t *testing.T) {
	t.Parallel()

	t.Run("CIMD: no registration, client_id is the URL, no secret", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			assert.Zero(t, f.registrations)
			assert.Equal(t, testCIMDURL, f.authorizations[0].Get("client_id"))
			assert.Equal(t, testCIMDURL, f.tokenForms[0].Get("client_id"))
			assert.False(t, f.tokenForms[0].Has("client_secret"))
			assert.Empty(t, f.tokenBasicAuth[0])
		})
		info, ok := client.TokenInfo()
		require.True(t, ok)
		assert.Equal(t, testCIMDURL, info.ClientID)
	})

	t.Run("authorize request: PKCE S256, state, resource, offline scope without openid", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Scopes: []string{"openid", "offline", "profile"}})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			q := f.authorizations[0]
			assert.Equal(t, "code", q.Get("response_type"))
			assert.Equal(t, "S256", q.Get("code_challenge_method"))
			assert.NotEmpty(t, q.Get("code_challenge"))
			assert.GreaterOrEqual(t, len(q.Get("state")), 8)
			assert.Equal(t, f.resourceURL(), q.Get("resource"))
			assert.Equal(t, "offline profile", q.Get("scope"))
			assert.Equal(t, f.resourceURL(), f.tokenForms[0].Get("resource"))
		})
	})

	t.Run("openid is dropped when the server lists no scopes", func(t *testing.T) {
		f := newFakeServer(t)
		delete(f.metadata, "scopes_supported")
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Scopes: []string{"openid", "offline"}})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { assert.Equal(t, "offline", f.authorizations[0].Get("scope")) })
	})

	t.Run("openid is dropped before scopes are defaulted", func(t *testing.T) {
		for _, tt := range []struct {
			scopes []string
			want   string
		}{
			{[]string{"openid"}, "offline"},
			{[]string{"openid profile offline"}, "profile offline"},
		} {
			f := newFakeServer(t)
			require.NoError(t, f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Scopes: tt.scopes}).Connect(t.Context()))
			f.locked(func() { assert.Equal(t, tt.want, f.authorizations[0].Get("scope")) })
		}
	})

	t.Run("default scope is offline", func(t *testing.T) {
		f := newFakeServer(t)
		require.NoError(t, f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL}).Connect(t.Context()))
		f.locked(func() { assert.Equal(t, "offline", f.authorizations[0].Get("scope")) })
	})

	t.Run("CIMD unsupported by the AS falls back to DCR", func(t *testing.T) {
		f := newFakeServer(t)
		f.metadata["client_id_metadata_document_supported"] = false
		require.NoError(t, f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL}).Connect(t.Context()))
		f.locked(func() {
			assert.Equal(t, 1, f.registrations)
			assert.Equal(t, "dcr-client-1", f.authorizations[0].Get("client_id"))
		})
	})

	t.Run("DCR asked none, got client_secret_post: secret used at token and refresh", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{})
		require.NoError(t, client.Connect(t.Context()))
		client.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		f.locked(func() {
			require.Len(t, f.tokenForms, 2)
			for _, form := range f.tokenForms {
				assert.Equal(t, "dcr-client-1", form.Get("client_id"))
				assert.Equal(t, "dcr-secret-1", form.Get("client_secret"))
			}
			assert.Equal(t, "refresh_token", f.tokenForms[1].Get("grant_type"))
		})
	})

	t.Run("DCR with client_secret_basic sends a Basic header", func(t *testing.T) {
		f := newFakeServer(t)
		f.registerAuthMethod = "client_secret_basic"
		require.NoError(t, f.newClient(t, AgentClientConfig{}).Connect(t.Context()))
		f.locked(func() {
			assert.True(t, strings.HasPrefix(f.tokenBasicAuth[0], "Basic "))
			assert.False(t, f.tokenForms[0].Has("client_secret"))
		})
	})

	t.Run("stored registration expiring within a day is replaced", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		redirect := freeLoopbackRedirect(t)
		reg, _ := json.Marshal(storedRegistration{
			ClientID: "old", ClientSecret: "old-secret", TokenEndpointAuthMethod: "client_secret_post",
			ClientSecretExpiresAt: time.Now().Add(time.Hour).Unix(), RedirectURI: redirect,
		})
		require.NoError(t, storage.SetKey("kinde_agent_registration_"+storageHash(f.issuer, redirect), reg))
		require.NoError(t, f.newClient(t, AgentClientConfig{Storage: storage, RedirectURI: redirect}).Connect(t.Context()))
		f.locked(func() {
			assert.Equal(t, 1, f.registrations)
			assert.Equal(t, "dcr-client-1", f.authorizations[0].Get("client_id"))
		})
	})

	t.Run("valid stored registration with the same redirect is reused", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		redirect := freeLoopbackRedirect(t)
		reg, _ := json.Marshal(storedRegistration{
			ClientID: "kept", ClientSecret: "kept-secret", TokenEndpointAuthMethod: "client_secret_post",
			ClientSecretExpiresAt: time.Now().Add(10 * 24 * time.Hour).Unix(), RedirectURI: redirect,
		})
		require.NoError(t, storage.SetKey("kinde_agent_registration_"+storageHash(f.issuer, redirect), reg))
		require.NoError(t, f.newClient(t, AgentClientConfig{Storage: storage, RedirectURI: redirect}).Connect(t.Context()))
		f.locked(func() {
			assert.Zero(t, f.registrations)
			assert.Equal(t, "kept", f.authorizations[0].Get("client_id"))
		})
	})

	t.Run("clients with different redirects keep their own registrations", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		redirects := []string{freeLoopbackRedirect(t), freeLoopbackRedirect(t)}
		for range 2 {
			for _, redirect := range redirects {
				client := f.newClient(t, AgentClientConfig{Storage: storage, RedirectURI: redirect})
				require.NoError(t, client.Connect(t.Context()))
				require.NoError(t, client.Disconnect(t.Context(), false))
			}
		}
		f.locked(func() { assert.Equal(t, 2, f.registrations) })
	})

	t.Run("token invalid_client re-registers once, then re-authorizes", func(t *testing.T) {
		f := newFakeServer(t)
		f.tokenErrors = []string{"invalid_client"}
		require.NoError(t, f.newClient(t, AgentClientConfig{}).Connect(t.Context()))
		f.locked(func() {
			assert.Equal(t, 2, f.registrations)
			assert.Len(t, f.authorizations, 2)
			assert.Equal(t, "dcr-client-2", f.authorizations[1].Get("client_id"))
		})
	})

	t.Run("token invalid_client re-registers even if the old registration can't be deleted", func(t *testing.T) {
		f := newFakeServer(t)
		f.tokenErrors = []string{"invalid_client"}
		cfg := AgentClientConfig{Storage: &failingDeleteStorage{Storage: NewMemoryStorage()}, RedirectURI: freeLoopbackRedirect(t)}
		require.NoError(t, f.newClient(t, cfg).Connect(t.Context()))
		f.locked(func() { assert.Equal(t, 2, f.registrations) })
	})

	t.Run("token invalid_client twice gives up", func(t *testing.T) {
		f := newFakeServer(t)
		f.tokenErrors = []string{"invalid_client", "invalid_client"}
		err := f.newClient(t, AgentClientConfig{}).Connect(t.Context())
		var oauthErr *OAuthError
		require.ErrorAs(t, err, &oauthErr)
		assert.Equal(t, "invalid_client", oauthErr.Code)
	})

	t.Run("pre-registered client", func(t *testing.T) {
		f := newFakeServer(t)
		f.metadata["client_id_metadata_document_supported"] = false
		require.NoError(t, f.newClient(t, AgentClientConfig{ClientID: "pre", ClientSecret: "pre-secret"}).Connect(t.Context()))
		f.locked(func() {
			assert.Zero(t, f.registrations)
			assert.Equal(t, "pre", f.tokenForms[0].Get("client_id"))
			assert.Equal(t, "pre-secret", f.tokenForms[0].Get("client_secret"))
		})
	})

	t.Run("pre-registered client with client_secret_basic", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientID: "pre", ClientSecret: "pre-secret", ClientAuthMethod: "client_secret_basic"})
		require.NoError(t, client.Connect(t.Context()))
		_, _, err := client.refreshAfter(t.Context(), client.generation)
		require.NoError(t, err)
		f.locked(func() {
			require.Len(t, f.tokenForms, 2)
			for i, form := range f.tokenForms {
				assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("pre:pre-secret")), f.tokenBasicAuth[i])
				assert.False(t, form.Has("client_secret"))
			}
		})
	})

	t.Run("invalid client auth method", func(t *testing.T) {
		for _, cfg := range []AgentClientConfig{
			{ClientID: "pre", ClientSecret: "pre-secret", ClientAuthMethod: "private_key_jwt"},
			{ClientID: "pre", ClientAuthMethod: "client_secret_basic"},
		} {
			cfg.ResourceURL = testResourceURL
			_, err := NewKindeAgentClient(cfg)
			assert.ErrorContains(t, err, "client auth method")
		}
	})

	t.Run("neither CIMD nor registration", func(t *testing.T) {
		f := newFakeServer(t)
		f.metadata["client_id_metadata_document_supported"] = false
		delete(f.metadata, "registration_endpoint")
		err := f.newClient(t, AgentClientConfig{}).Connect(t.Context())
		assert.ErrorContains(t, err, "configure ClientID")
	})
}

func TestAgentClientCallback(t *testing.T) {
	t.Parallel()

	t.Run("state mismatch aborts", func(t *testing.T) {
		f := newFakeServer(t)
		f.browserState = "attacker-state"
		err := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL}).Connect(t.Context())
		assert.ErrorContains(t, err, "state does not match")
		f.locked(func() { assert.Empty(t, f.tokenForms) })
	})

	t.Run("redirect path with braces", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, RedirectURI: "http://127.0.0.1/{callback"})
		require.NoError(t, client.Connect(t.Context()))
	})

	t.Run("Connect without OpenBrowser needs login", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		client.cfg.OpenBrowser = nil
		assert.ErrorIs(t, client.Connect(t.Context()), ErrLoginRequired)
	})
}

func httptestRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(`{"jsonrpc":"2.0"}`))
	require.NoError(t, err)
	return req
}

// streamingRequest has a body without GetBody, so it can't be resent.
func streamingRequest(t *testing.T, target string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, io.NopCloser(strings.NewReader("data")))
	require.NoError(t, err)
	require.Nil(t, req.GetBody)
	return req
}

func TestAgentClientTokens(t *testing.T) {
	t.Parallel()

	t.Run("Do sends the bearer token", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("Do refuses another origin", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		_, err := client.Do(httptestRequest(t, "https://evil.example.com/mcp"))
		assert.ErrorContains(t, err, "refusing to send the access token")
	})

	t.Run("Do refreshes without waiting for the 401 body to end", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			f.validTokens = map[string]bool{}
			f.holdUnauthorized = true
		})
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		resp, err := client.Do(httptestRequest(t, f.resourceURL()).WithContext(ctx))
		require.NoError(t, err)
		defer resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("Do refuses paths outside the resource", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		for _, path := range []string{"/other", "/mcp-other", "/mcp/../other", "/mcp/%2e%2e/other", "/mcp/..%2fother"} {
			_, err := client.Do(httptestRequest(t, f.server.URL+path))
			assert.ErrorContains(t, err, "refusing to send the access token", path)
		}
		resp, err := client.Do(httptestRequest(t, f.resourceURL()+"/tools"))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("Do refuses a request without a URL", func(t *testing.T) {
		f := newFakeServer(t)
		_, err := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL}).Do(&http.Request{})
		assert.Error(t, err)
	})

	t.Run("Do closes the request body when it doesn't send the request", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		for _, target := range []string{"https://evil.example.com/mcp", f.resourceURL()} {
			body := &closeRecorder{Reader: strings.NewReader("data")}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, target, body)
			require.NoError(t, err)
			_, err = client.Do(req)
			require.Error(t, err)
			assert.True(t, body.closed, target)
		}
	})

	t.Run("Do before Connect needs login", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		_, err := client.Do(httptestRequest(t, f.resourceURL()))
		assert.ErrorIs(t, err, ErrLoginRequired)
	})

	t.Run("refresh without refresh_token keeps the old one", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { f.validTokens = map[string]bool{} })
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode, "401 triggers one refresh and a retry with the body")
		assert.Equal(t, "rt-1", client.tokens.RefreshToken)
		f.locked(func() { assert.Equal(t, "rt-1", f.tokenForms[1].Get("refresh_token")) })
	})

	t.Run("refresh with a new refresh_token replaces it", func(t *testing.T) {
		f := newFakeServer(t)
		f.rotateRefresh = true
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { f.validTokens = map[string]bool{} })
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, "rt-rotated-1", client.tokens.RefreshToken)
	})

	t.Run("invalid_grant clears tokens and needs login", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			f.validTokens = map[string]bool{}
			f.tokenErrors = []string{"invalid_grant"}
		})
		_, err := client.Do(httptestRequest(t, f.resourceURL()))
		assert.ErrorIs(t, err, ErrLoginRequired)
		_, ok := client.TokenInfo()
		assert.False(t, ok)
	})

	t.Run("concurrent 401s make exactly one refresh request", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			f.validTokens = map[string]bool{}
			f.refreshDelay = 50 * time.Millisecond
		})
		var wg sync.WaitGroup
		for range 5 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := client.Do(httptestRequest(t, f.resourceURL()))
				if assert.NoError(t, err) {
					assert.Equal(t, http.StatusOK, resp.StatusCode)
					resp.Body.Close()
				}
			}()
		}
		wg.Wait()
		f.locked(func() { assert.Equal(t, 1, f.refreshCalls) })
	})

	t.Run("stored tokens are reused by a new client", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		require.NoError(t, f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage}).Connect(t.Context()))
		second := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, second.Connect(t.Context()))
		f.locked(func() { assert.Len(t, f.authorizations, 1) })
	})

	t.Run("Disconnect revokes with the client's auth and clears storage", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		client := f.newClient(t, AgentClientConfig{Storage: storage})
		require.NoError(t, client.Connect(t.Context()))
		require.NoError(t, client.Disconnect(t.Context(), false))
		f.locked(func() {
			require.Len(t, f.revocations, 1)
			assert.Equal(t, "rt-1", f.revocations[0].Get("token"))
			assert.Equal(t, "refresh_token", f.revocations[0].Get("token_type_hint"))
			assert.Equal(t, "dcr-client-1", f.revocations[0].Get("client_id"))
			assert.Equal(t, "dcr-secret-1", f.revocations[0].Get("client_secret"))
		})
		_, err := storage.GetKey("kinde_agent_tokens_" + storageHash(f.issuer, f.resourceURL()))
		assert.Error(t, err, "tokens cleared")
		_, err = storage.GetKey("kinde_agent_registration_" + storageHash(f.issuer, defaultRedirectURI))
		assert.NoError(t, err, "registration kept without forget")

		require.NoError(t, client.Disconnect(t.Context(), true))
		_, err = storage.GetKey("kinde_agent_registration_" + storageHash(f.issuer, defaultRedirectURI))
		assert.Error(t, err, "registration cleared with forget")
	})

	t.Run("a token rejected after refresh is dropped so Connect signs in again", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { f.rejectAll = true })
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		f.locked(func() { f.rejectAll = false })
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { assert.Len(t, f.authorizations, 2) })
	})

	t.Run("a rejected token without a refresh token is dropped so Connect signs in again", func(t *testing.T) {
		f := newFakeServer(t)
		f.noRefreshToken = true
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { f.validTokens = map[string]bool{} })
		_, err := client.Do(httptestRequest(t, f.resourceURL()))
		assert.ErrorIs(t, err, ErrLoginRequired)
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { assert.Len(t, f.authorizations, 2) })
	})

	t.Run("without a refresh token the access token is used until it expires", func(t *testing.T) {
		f := newFakeServer(t)
		f.noRefreshToken = true
		f.expiresIn = 30
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("a scope omitted at login is the requested one", func(t *testing.T) {
		f := newFakeServer(t)
		f.omitScope = true
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Scopes: []string{"offline", "profile"}})
		require.NoError(t, client.Connect(t.Context()))
		info, _ := client.TokenInfo()
		assert.Equal(t, []string{"offline", "profile"}, info.Scopes)
	})

	t.Run("a scope omitted on refresh is the previously granted one, not the requested one", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Scopes: []string{"offline", "profile"}})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			f.omitScope = true
			f.validTokens = map[string]bool{}
		})
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		info, _ := client.TokenInfo()
		assert.Equal(t, []string{"offline"}, info.Scopes)
	})

	t.Run("a rotated refresh token is kept when storing it fails, and Connect stores it later", func(t *testing.T) {
		f := newFakeServer(t)
		f.rotateRefresh = true
		storage := &failingSetStorage{Storage: NewMemoryStorage()}
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, client.Connect(t.Context()))
		storage.fail.Store(true)
		f.locked(func() { f.validTokens = map[string]bool{} })
		_, err := client.Do(httptestRequest(t, f.resourceURL()))
		assert.ErrorContains(t, err, "failed to store tokens")
		assert.Equal(t, "rt-rotated-1", client.tokens.RefreshToken)
		assert.ErrorContains(t, client.Connect(t.Context()), "failed to store tokens")

		storage.fail.Store(false)
		require.NoError(t, client.Connect(t.Context()))
		restarted := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, restarted.Connect(t.Context()))
		assert.Equal(t, "rt-rotated-1", restarted.tokens.RefreshToken)
		f.locked(func() { assert.Len(t, f.authorizations, 1) })
	})

	t.Run("rejected tokens that can't be deleted are not reused", func(t *testing.T) {
		f := newFakeServer(t)
		storage := &failingDeleteStorage{Storage: NewMemoryStorage()}
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { f.rejectAll = true })
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		f.locked(func() { f.rejectAll = false })
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { assert.Len(t, f.authorizations, 2) })

		restarted := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, restarted.Connect(t.Context()))
		assert.Equal(t, client.tokens.AccessToken, restarted.tokens.AccessToken, "the new sign-in replaced them")
	})

	t.Run("invalid_grant reports tokens that can't be deleted and doesn't reuse them", func(t *testing.T) {
		f := newFakeServer(t)
		storage := &failingDeleteStorage{Storage: NewMemoryStorage()}
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			f.validTokens = map[string]bool{}
			f.tokenErrors = []string{"invalid_grant"}
		})
		_, err := client.Do(httptestRequest(t, f.resourceURL()))
		assert.ErrorIs(t, err, ErrLoginRequired)
		assert.ErrorContains(t, err, "failed to clear stored tokens")
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { assert.Len(t, f.authorizations, 2) })
	})

	t.Run("a late 401 for the previous issuer leaves the new issuer's tokens alone", func(t *testing.T) {
		f := newFakeServer(t)
		f.noRefreshToken = true
		storage := NewMemoryStorage()
		cfg := AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage}
		client := f.newClient(t, cfg)
		require.NoError(t, client.Connect(t.Context()))
		rejected := client.generation

		// The trailing slash makes it another issuer with the same metadata URL.
		f.locked(func() {
			f.issuer += "/"
			f.metadata["issuer"] = f.issuer
		})
		other := f.newClient(t, cfg)
		require.NoError(t, other.Connect(t.Context()))
		later := time.Now().Add(metadataCacheTTL + time.Minute)
		client.now = func() time.Time { return later }
		require.NoError(t, client.mu.lock(t.Context()))
		err := client.ensureMetadataLocked(t.Context())
		client.mu.unlock()
		require.NoError(t, err)

		client.discardTokens(t.Context(), rejected)
		_, err = storage.GetKey("kinde_agent_tokens_" + storageHash(f.issuer, f.resourceURL()))
		require.NoError(t, err)
		token, _, err := client.refreshAfter(t.Context(), rejected)
		require.NoError(t, err, "the new issuer's token wasn't the rejected one")
		assert.Equal(t, other.tokens.AccessToken, token)
	})

	t.Run("an expiring replacement is refreshed before the retry", func(t *testing.T) {
		f := newFakeServer(t)
		f.expiresIn = 30
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		rejected := client.generation
		replacement, _, err := client.refreshAfter(t.Context(), rejected)
		require.NoError(t, err)
		token, _, err := client.refreshAfter(t.Context(), rejected)
		require.NoError(t, err)
		assert.NotEqual(t, replacement, token)
	})

	t.Run("tokens are reused only while the discovered resource is the same", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		cfg := AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage}
		running := f.newClient(t, cfg)
		require.NoError(t, running.Connect(t.Context()))
		later := time.Now().Add(metadataCacheTTL + time.Minute)
		running.now = func() time.Time { return later }
		require.NoError(t, running.Connect(t.Context()))
		f.locked(func() {
			require.Len(t, f.authorizations, 1, "reused after re-discovery")
			f.prmResource = f.server.URL + "/"
		})

		later = later.Add(metadataCacheTTL + time.Minute)
		_, err := running.Do(httptestRequest(t, f.resourceURL()))
		assert.ErrorIs(t, err, ErrLoginRequired, "in-memory tokens are dropped")
		restarted := f.newClient(t, cfg)
		require.NoError(t, restarted.Connect(t.Context()))
		f.locked(func() {
			require.Len(t, f.authorizations, 2, "stored tokens are not reused")
			assert.Equal(t, f.prmResource, f.authorizations[1].Get("resource"))
		})
	})

	t.Run("tokens keep the registration they were issued to", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		require.NoError(t, f.newClient(t, AgentClientConfig{Storage: storage}).Connect(t.Context()))
		second, err := NewKindeAgentClient(AgentClientConfig{ResourceURL: f.resourceURL() + "/tools", Storage: storage, OpenBrowser: f.browser})
		require.NoError(t, err)
		require.NoError(t, second.Connect(t.Context()))
		f.locked(func() { require.Equal(t, 2, f.registrations, "the second login replaced the issuer's registration") })

		first := f.newClient(t, AgentClientConfig{Storage: storage})
		require.NoError(t, first.Connect(t.Context()))
		f.locked(func() { assert.Len(t, f.authorizations, 2, "the first tokens are still usable") })
		require.NoError(t, first.Disconnect(t.Context(), false))
		f.locked(func() {
			require.Len(t, f.revocations, 1)
			assert.Equal(t, "dcr-client-1", f.revocations[0].Get("client_id"))
			assert.Equal(t, "dcr-secret-1", f.revocations[0].Get("client_secret"))
		})
	})

	t.Run("invalid_client for older tokens keeps the current registration", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		first := f.newClient(t, AgentClientConfig{Storage: storage})
		require.NoError(t, first.Connect(t.Context()))
		second, err := NewKindeAgentClient(AgentClientConfig{ResourceURL: f.resourceURL() + "/tools", Storage: storage, OpenBrowser: f.browser})
		require.NoError(t, err)
		require.NoError(t, second.Connect(t.Context()))
		f.locked(func() {
			f.validTokens = map[string]bool{}
			f.tokenErrors = []string{"invalid_client"}
		})
		_, err = first.Do(httptestRequest(t, f.resourceURL()))
		assert.ErrorIs(t, err, ErrLoginRequired)
		reg := second.loadRegistration()
		require.NotNil(t, reg)
		assert.Equal(t, "dcr-client-2", reg.ClientID)
	})

	t.Run("a 401 for a body that can't be resent refreshes for the next request", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { f.validTokens = map[string]bool{} })
		for _, want := range []int{http.StatusUnauthorized, http.StatusOK} {
			resp, err := client.Do(streamingRequest(t, f.resourceURL()))
			require.NoError(t, err)
			resp.Body.Close()
			assert.Equal(t, want, resp.StatusCode)
		}
		f.locked(func() {
			assert.Equal(t, 1, f.refreshCalls)
			assert.Len(t, f.authorizations, 1, "no new sign-in")
		})
	})

	t.Run("repeated 401s for bodies that can't be resent make Connect sign in again", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() { f.rejectAll = true })
		for range 2 {
			resp, err := client.Do(streamingRequest(t, f.resourceURL()))
			require.NoError(t, err)
			resp.Body.Close()
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		}
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			assert.Equal(t, 1, f.refreshCalls)
			assert.Len(t, f.authorizations, 2)
		})
	})

	t.Run("Do accepts a request without a header map", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		resp, err := client.Do(&http.Request{Method: http.MethodGet, URL: client.resource})
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	})

	t.Run("stored tokens requested with other scopes are not reused", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		require.NoError(t, f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage}).Connect(t.Context()))
		wider := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage, Scopes: []string{"profile", "offline"}})
		require.NoError(t, wider.Connect(t.Context()))
		same := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage, Scopes: []string{"offline", "profile"}})
		require.NoError(t, same.Connect(t.Context()))
		f.locked(func() { assert.Len(t, f.authorizations, 2, "scope order doesn't matter") })
	})

	t.Run("refresh uses the identity that owns the tokens, not the preferred one", func(t *testing.T) {
		f := newFakeServer(t)
		f.metadata["client_id_metadata_document_supported"] = false
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			f.metadata["client_id_metadata_document_supported"] = true
			f.validTokens = map[string]bool{}
		})
		later := time.Now().Add(metadataCacheTTL + time.Minute)
		client.now = func() time.Time { return later }
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		f.locked(func() {
			require.Len(t, f.tokenForms, 2)
			assert.Equal(t, "dcr-client-1", f.tokenForms[1].Get("client_id"))
			assert.Equal(t, "dcr-secret-1", f.tokenForms[1].Get("client_secret"))
		})
	})

	t.Run("Disconnect uses the issuer that granted the tokens after the resource moves to another", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, client.Connect(t.Context()))
		key := client.tokenKey()

		// The trailing slash makes it another issuer with the same metadata URL.
		f.locked(func() {
			f.issuer += "/"
			f.metadata["issuer"] = f.issuer
			f.metadata["revocation_endpoint"] = f.server.URL + "/other/revoke"
		})
		later := time.Now().Add(metadataCacheTTL + time.Minute)
		client.now = func() time.Time { return later }

		require.NoError(t, client.Disconnect(t.Context(), false))
		f.locked(func() {
			require.Len(t, f.revocations, 1)
			assert.Equal(t, "rt-1", f.revocations[0].Get("token"))
		})
		_, err := storage.GetKey(key)
		assert.Error(t, err, "tokens cleared")
	})

	t.Run("Disconnect reports a rejected revocation and still clears storage", func(t *testing.T) {
		f := newFakeServer(t)
		f.revokeStatus = http.StatusUnauthorized
		storage := NewMemoryStorage()
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, client.Connect(t.Context()))
		assert.ErrorContains(t, client.Disconnect(t.Context(), false), "failed to revoke tokens")
		_, err := storage.GetKey("kinde_agent_tokens_" + storageHash(f.issuer, f.resourceURL()))
		assert.Error(t, err, "tokens cleared")
	})

	t.Run("a token another client refreshed is used instead of the old refresh token", func(t *testing.T) {
		f := newFakeServer(t)
		cfg := AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: NewMemoryStorage()}
		first, second := f.newClient(t, cfg), f.newClient(t, cfg)
		require.NoError(t, first.Connect(t.Context()))
		require.NoError(t, second.Connect(t.Context()))
		f.locked(func() {
			f.rotateRefresh = true
			f.validTokens = map[string]bool{}
		})
		for _, client := range []*KindeAgentClient{first, second} {
			resp, err := client.Do(httptestRequest(t, f.resourceURL()))
			require.NoError(t, err)
			resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
		}
		f.locked(func() { assert.Equal(t, 1, f.refreshCalls) })
	})

	t.Run("dropping rejected tokens keeps newer ones another client stored", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		cfg := AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage}
		first, second := f.newClient(t, cfg), f.newClient(t, cfg)
		require.NoError(t, first.Connect(t.Context()))
		require.NoError(t, second.Connect(t.Context()))
		rejected := second.generation
		f.locked(func() { f.validTokens = map[string]bool{} })
		resp, err := first.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()

		second.discardTokens(t.Context(), rejected)
		require.NoError(t, second.Connect(t.Context()))
		assert.Equal(t, first.tokens.AccessToken, second.tokens.AccessToken)
		f.locked(func() { assert.Len(t, f.authorizations, 1) })
	})

	t.Run("a refresh token another client rotated is used even if the access token is the same", func(t *testing.T) {
		f := newFakeServer(t)
		cfg := AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: NewMemoryStorage()}
		first, second := f.newClient(t, cfg), f.newClient(t, cfg)
		require.NoError(t, first.Connect(t.Context()))
		require.NoError(t, second.Connect(t.Context()))
		rotated := *first.tokens
		rotated.RefreshToken = "rt-2"
		first.tokens = &rotated
		require.NoError(t, first.persistTokensLocked())

		f.locked(func() { f.validTokens = map[string]bool{} })
		resp, err := second.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		f.locked(func() { assert.Equal(t, "rt-2", f.tokenForms[len(f.tokenForms)-1].Get("refresh_token")) })
	})

	t.Run("losing a refresh race to another client doesn't need a new sign-in", func(t *testing.T) {
		f := newFakeServer(t)
		cfg := AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: NewMemoryStorage()}
		first := f.newClient(t, cfg)
		require.NoError(t, first.Connect(t.Context()))

		var once sync.Once
		cfg.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/token") {
				once.Do(func() {
					f.locked(func() { f.validTokens = map[string]bool{} })
					resp, err := first.Do(httptestRequest(t, f.resourceURL()))
					if assert.NoError(t, err) {
						resp.Body.Close()
					}
					f.locked(func() { f.tokenErrors = []string{"invalid_grant"} })
				})
			}
			return http.DefaultTransport.RoundTrip(r)
		})}
		second := f.newClient(t, cfg)
		require.NoError(t, second.Connect(t.Context()))
		second.tokens.ExpiresAt = time.Now()
		require.NoError(t, second.Connect(t.Context()))
		assert.Equal(t, first.tokens.AccessToken, second.tokens.AccessToken)
		f.locked(func() { assert.Len(t, f.authorizations, 1) })
	})

	t.Run("cancelling a request doesn't lose a rotated refresh token", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		f.locked(func() {
			f.rotateRefresh = true
			f.refreshDelay = time.Second
			f.validTokens = map[string]bool{}
		})
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := client.Do(httptestRequest(t, f.resourceURL()).WithContext(ctx))
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 900*time.Millisecond, "the caller doesn't wait for the refresh")

		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, "rt-rotated-1", client.tokens.RefreshToken)
		f.locked(func() { assert.Equal(t, 1, f.refreshCalls) })
	})

	t.Run("a sign-in doesn't block TokenInfo or requests whose context ends", func(t *testing.T) {
		f := newFakeServer(t)
		var client *KindeAgentClient
		client = f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, OpenBrowser: func(authURL string) error {
			_, ok := client.TokenInfo()
			assert.False(t, ok)
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			_, err := client.Do(httptestRequest(t, f.resourceURL()).WithContext(ctx))
			assert.ErrorIs(t, err, context.DeadlineExceeded)
			assert.ErrorIs(t, client.Disconnect(ctx, false), context.DeadlineExceeded)
			return f.browser(authURL)
		}})
		require.NoError(t, client.Connect(t.Context()))
		info, ok := client.TokenInfo()
		assert.True(t, ok)
		assert.Equal(t, testCIMDURL, info.ClientID)
	})

	t.Run("only the client's own requests have a default timeout", func(t *testing.T) {
		f := newFakeServer(t)
		for _, httpClient := range []*http.Client{nil, {}} {
			client := f.newClient(t, AgentClientConfig{HTTPClient: httpClient})
			assert.Zero(t, client.resourceClient.Timeout, "responses from the resource may be long streams")
			assert.Equal(t, defaultClientTimeout, client.httpClient.Timeout)
			assert.Equal(t, defaultClientTimeout, client.authClient.Timeout)
		}
		client := f.newClient(t, AgentClientConfig{HTTPClient: &http.Client{Timeout: time.Second}})
		assert.Equal(t, time.Second, client.resourceClient.Timeout)
		assert.Equal(t, time.Second, client.authClient.Timeout)
	})

	t.Run("a request that succeeds after a recovery allows another one", func(t *testing.T) {
		f := newFakeServer(t)
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		for range 2 {
			f.locked(func() { f.validTokens = map[string]bool{} })
			resp, err := client.Do(streamingRequest(t, f.resourceURL()))
			require.NoError(t, err)
			resp.Body.Close()
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

			resp, err = client.Do(httptestRequest(t, f.resourceURL()))
			require.NoError(t, err)
			resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
		}
	})

	t.Run("Do stores tokens that couldn't be stored before", func(t *testing.T) {
		f := newFakeServer(t)
		storage := &failingSetStorage{Storage: NewMemoryStorage()}
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		storage.fail.Store(true)
		require.Error(t, client.Connect(t.Context()))
		storage.fail.Store(false)
		resp, err := client.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()
		assert.NotNil(t, client.readTokens())
	})

	t.Run("Disconnect revokes its own tokens and keeps ones issued to another client", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		first := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		second := f.newClient(t, AgentClientConfig{ClientID: "other", Storage: storage})
		require.NoError(t, first.Connect(t.Context()))
		require.NoError(t, second.Connect(t.Context()))

		assert.ErrorContains(t, first.Disconnect(t.Context(), false), `issued to client "other"`)
		f.locked(func() {
			require.Len(t, f.revocations, 1)
			assert.Equal(t, testCIMDURL, f.revocations[0].Get("client_id"))
		})
		assert.Nil(t, first.tokens)
		require.NotNil(t, second.readTokens())
		assert.Equal(t, "other", second.readTokens().ClientID, "the other client's tokens are kept")
	})

	t.Run("Disconnect also revokes and clears tokens another client stored", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		cfg := AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage}
		first, second := f.newClient(t, cfg), f.newClient(t, cfg)
		require.NoError(t, first.Connect(t.Context()))
		require.NoError(t, second.Connect(t.Context()))
		f.locked(func() {
			f.rotateRefresh = true
			f.validTokens = map[string]bool{}
		})
		resp, err := first.Do(httptestRequest(t, f.resourceURL()))
		require.NoError(t, err)
		resp.Body.Close()

		require.NoError(t, second.Disconnect(t.Context(), false))
		f.locked(func() {
			require.Len(t, f.revocations, 2)
			assert.Equal(t, "rt-1", f.revocations[0].Get("token"))
			assert.Equal(t, "rt-rotated-1", f.revocations[1].Get("token"))
		})
		_, err = storage.GetKey(second.tokenKey())
		assert.Error(t, err, "tokens cleared")
	})

	t.Run("Disconnect reports a storage failure", func(t *testing.T) {
		f := newFakeServer(t)
		storage := &failingDeleteStorage{Storage: NewMemoryStorage()}
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage})
		require.NoError(t, client.Connect(t.Context()))
		assert.ErrorContains(t, client.Disconnect(t.Context(), false), "failed to clear stored tokens")
	})

	t.Run("Disconnect refuses tokens issued to another client and keeps them", func(t *testing.T) {
		f := newFakeServer(t)
		storage := NewMemoryStorage()
		require.NoError(t, f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL, Storage: storage}).Connect(t.Context()))
		other := f.newClient(t, AgentClientConfig{Storage: storage})
		assert.ErrorContains(t, other.Disconnect(t.Context(), false), testCIMDURL)
		f.locked(func() { assert.Empty(t, f.revocations) })
		_, err := storage.GetKey("kinde_agent_tokens_" + storageHash(f.issuer, f.resourceURL()))
		assert.NoError(t, err, "tokens kept")
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// closeRecorder is a request body that records being closed.
type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

// failingSetStorage is a Storage whose SetKey fails once fail is set, like a locked keychain.
type failingSetStorage struct {
	Storage
	fail atomic.Bool
}

func (s *failingSetStorage) SetKey(key string, value []byte) error {
	if s.fail.Load() {
		return fmt.Errorf("keychain locked")
	}
	return s.Storage.SetKey(key, value)
}

// failingDeleteStorage is a Storage whose DeleteKey always fails, like a locked keychain.
type failingDeleteStorage struct{ Storage }

func (failingDeleteStorage) DeleteKey(string) error { return fmt.Errorf("keychain locked") }

func TestAgentClientRedirects(t *testing.T) {
	t.Parallel()

	newTarget := func(t *testing.T) (*httptest.Server, *[]*http.Request, *sync.Mutex) {
		var mu sync.Mutex
		var got []*http.Request
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, r)
		}))
		t.Cleanup(target.Close)
		return target, &got, &mu
	}

	t.Run("Do returns the redirect instead of forwarding the token", func(t *testing.T) {
		f := newFakeServer(t)
		target, got, mu := newTarget(t)
		f.locked(func() { f.redirectTo = target.URL })
		client := f.newClient(t, AgentClientConfig{ClientMetadataURL: testCIMDURL})
		require.NoError(t, client.Connect(t.Context()))
		resp, err := client.Do(httptestRequest(t, f.resourceURL()+"/redirect"))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
		mu.Lock()
		defer mu.Unlock()
		assert.Empty(t, *got)
	})

	t.Run("revocation does not resend the client secret to a redirect", func(t *testing.T) {
		f := newFakeServer(t)
		target, got, mu := newTarget(t)
		f.locked(func() {
			f.redirectTo = target.URL
			f.metadata["revocation_endpoint"] = f.server.URL + "/redirect"
		})
		client := f.newClient(t, AgentClientConfig{})
		require.NoError(t, client.Connect(t.Context()))
		assert.ErrorContains(t, client.Disconnect(t.Context(), false), "failed to revoke tokens", "the token wasn't revoked")
		mu.Lock()
		defer mu.Unlock()
		assert.Empty(t, *got)
	})
}
