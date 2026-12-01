package agents

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/oauth2"
)

const (
	metadataCacheTTL       = 5 * time.Minute
	refreshBeforeExpiry    = 60 * time.Second
	reregisterBeforeExpiry = 24 * time.Hour
	defaultClientName      = "Kinde Go agent"
	defaultClientTimeout   = 30 * time.Second
)

// ErrLoginRequired is returned when there are no usable tokens; call Connect to sign in again.
var ErrLoginRequired = errors.New("agents: login required")

// AgentClientConfig configures KindeAgentClient.
type AgentClientConfig struct {
	// ResourceURL is the MCP or API URL to call. Required.
	ResourceURL string
	// ClientMetadataURL is the https URL of this agent's client ID metadata document (CIMD).
	// Preferred whenever the agent has somewhere public to host it.
	ClientMetadataURL string
	// ClientID and ClientSecret identify a pre-registered client, as an alternative to CIMD and DCR.
	ClientID     string
	ClientSecret string
	// ClientAuthMethod is how a pre-registered client sends ClientSecret: "client_secret_post"
	// (the default, and what Kinde supports) or "client_secret_basic".
	ClientAuthMethod string
	// ClientName is sent when registering dynamically. Defaults to "Kinde Go agent".
	ClientName string
	// RedirectURI is the loopback callback, e.g. "http://127.0.0.1:53682/callback". Defaults to
	// "http://127.0.0.1/callback" on an ephemeral port. Use a fixed port with DCR, or the client
	// re-registers whenever the port changes.
	RedirectURI string
	// Scopes defaults to ["offline"]. openid is always dropped: this flow issues no ID token.
	Scopes []string
	// Storage persists tokens and the DCR registration. Defaults to memory. frameworks/cli's
	// keyring session implements it.
	Storage Storage
	// HTTPClient is used for every request. If it has no timeout, discovery, registration,
	// token and revocation requests time out after 30 seconds, and Do doesn't, so it can
	// return long streams.
	HTTPClient *http.Client
	// OpenBrowser opens authURL in the system browser. Required for Connect to sign in.
	OpenBrowser func(authURL string) error
}

// TokenInfo describes the current tokens without exposing them.
type TokenInfo struct {
	ClientID  string
	Scopes    []string
	ExpiresAt time.Time
}

type clientIdentity struct {
	id         string
	secret     string
	authMethod string // none, client_secret_post or client_secret_basic
	dynamic    bool
	// registration is set for a dynamically registered client.
	registration *storedRegistration
}

type storedTokens struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
	Scope        string    `json:"scope,omitempty"`
	ClientID     string    `json:"client_id"`
	Resource     string    `json:"resource,omitempty"` // the resource parameter the grant was issued for
	// RequestedScope is the sorted scope the grant was requested with. Tokens requested with
	// other scopes aren't reused, so a client that asks for more signs in again.
	RequestedScope string `json:"requested_scope,omitempty"`
	// Registration is the dynamic registration the grant was issued to. A later login can
	// replace the one stored for the issuer, but refresh and revocation still need this one.
	Registration *storedRegistration `json:"registration,omitempty"`
}

type storedRegistration struct {
	ClientID                string `json:"client_id"`
	ClientSecret            string `json:"client_secret,omitempty"`
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method"`
	ClientSecretExpiresAt   int64  `json:"client_secret_expires_at"`
	RedirectURI             string `json:"redirect_uri"`
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

// ctxLock is a mutex whose lock gives up when the context ends.
type ctxLock chan struct{}

func (l ctxLock) lock(ctx context.Context) error {
	select {
	case l <- struct{}{}:
		return nil
	default:
	}
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l ctxLock) unlock() { <-l }

// KindeAgentClient signs a user in to an OAuth-protected MCP server or API and calls it with a
// bearer token. It works against any spec-compliant server, with Kinde's quirks handled. It is
// safe for concurrent use; refreshes are serialised.
type KindeAgentClient struct {
	cfg        AgentClientConfig
	resource   *url.URL
	httpClient *http.Client
	// resourceClient and authClient send requests that carry the access token or client
	// credentials. A redirect would forward them (the token even to plain http on the same
	// host), so neither follows redirects and the 3xx is returned instead.
	resourceClient *http.Client
	authClient     *http.Client
	storage        Storage
	now            func() time.Time

	published atomic.Pointer[storedTokens] // tokens, for TokenInfo to read without mu
	recovered atomic.Uint64                // generation obtained after a 401 on a request that couldn't be resent

	mu         ctxLock // guards the fields below, and is held during sign-in and refresh
	metadata   *AuthorizationServerMetadata
	metadataAt time.Time
	resourceID string // the protected resource identifier from discovery, sent as the resource parameter
	tokens     *storedTokens
	generation uint64 // incremented whenever tokens change
	unsaved    bool   // tokens couldn't be stored yet
	staleKey   string // storage key holding discarded tokens that couldn't be deleted
}

// NewKindeAgentClient validates cfg and applies defaults. It makes no network calls.
func NewKindeAgentClient(cfg AgentClientConfig) (*KindeAgentClient, error) {
	resource, err := parseSecureURL(cfg.ResourceURL)
	if err != nil {
		return nil, fmt.Errorf("resource URL: %w", err)
	}
	if cfg.ClientMetadataURL != "" {
		u, err := url.Parse(cfg.ClientMetadataURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path == "" || u.Path == "/" {
			return nil, fmt.Errorf("client metadata URL must be an https URL with a path")
		}
	}
	if cfg.ClientSecret != "" && cfg.ClientID == "" {
		return nil, fmt.Errorf("client secret given without a client ID")
	}
	switch cfg.ClientAuthMethod {
	case "":
		cfg.ClientAuthMethod = "client_secret_post"
	case "client_secret_post", "client_secret_basic":
		if cfg.ClientSecret == "" {
			return nil, fmt.Errorf("client auth method %q needs a client secret", cfg.ClientAuthMethod)
		}
	default:
		return nil, fmt.Errorf("unsupported client auth method %q", cfg.ClientAuthMethod)
	}
	if cfg.RedirectURI == "" {
		cfg.RedirectURI = defaultRedirectURI
	}
	if u, err := url.Parse(cfg.RedirectURI); err != nil || u.Scheme != "http" || !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("redirect URI %q must be an http loopback URI", cfg.RedirectURI)
	}
	if cfg.ClientName == "" {
		cfg.ClientName = defaultClientName
	}
	// Kinde's scoped issuer refuses openid, whatever the server advertises.
	cfg.Scopes = slices.DeleteFunc(strings.Fields(strings.Join(cfg.Scopes, " ")), func(s string) bool { return s == "openid" })
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"offline"}
	}
	var resourceClient http.Client
	if cfg.HTTPClient != nil {
		resourceClient = *cfg.HTTPClient
	}
	authClient := resourceClient
	if authClient.Timeout == 0 {
		authClient.Timeout = defaultClientTimeout
	}
	// Discovery follows redirects, but never to plain http: a tampered response there could
	// replace the token endpoint while keeping the issuer.
	httpClient := withSecureRedirects(&authClient)
	noRedirects := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resourceClient.CheckRedirect = noRedirects
	authClient.CheckRedirect = noRedirects
	storage := cfg.Storage
	if storage == nil {
		storage = NewMemoryStorage()
	}
	return &KindeAgentClient{
		cfg:            cfg,
		resource:       resource,
		httpClient:     httpClient,
		resourceClient: &resourceClient,
		authClient:     &authClient,
		storage:        storage,
		now:            time.Now,
		mu:             make(ctxLock, 1),
	}, nil
}

// Connect discovers the authorization server and makes sure there are usable tokens:
// stored ones, refreshed ones, or a new browser sign-in.
func (c *KindeAgentClient) Connect(ctx context.Context) error {
	if err := c.mu.lock(ctx); err != nil {
		return err
	}
	defer c.mu.unlock()
	if err := c.ensureMetadataLocked(ctx); err != nil {
		return err
	}
	if c.loadTokensLocked() {
		if !c.expiringLocked() {
			if c.unsaved {
				return c.persistTokensLocked()
			}
			return nil
		}
		err := c.refreshLocked(ctx)
		if err == nil {
			return nil
		}
		if !errors.Is(err, ErrLoginRequired) {
			return err
		}
	}
	return c.loginLocked(ctx)
}

// Do sends req to the resource with the bearer token, refreshing it when it is about to expire.
// The URL must be ResourceURL or a path under it. Redirects are returned, not followed.
// On a 401 it refreshes once and retries; a request with a body is retried only when
// req.GetBody is set (http.NewRequest sets it for common body types); otherwise the 401 is
// returned and the refreshed token is used by the next request. If the token can't be
// refreshed or the refreshed one also gets a 401, the tokens are dropped and the caller
// should call Connect to sign in again.
func (c *KindeAgentClient) Do(req *http.Request) (*http.Response, error) {
	if req.URL == nil {
		closeBody(req)
		return nil, errors.New("request has no URL")
	}
	// Path is decoded, so this also finds an escaped "..". Opaque would replace the path.
	if !resourceCovers(c.cfg.ResourceURL, req.URL) || req.URL.Opaque != "" || slices.Contains(strings.Split(req.URL.Path, "/"), "..") {
		closeBody(req)
		return nil, fmt.Errorf("refusing to send the access token to %s%s: only %s%s and paths under it are allowed",
			origin(req.URL), req.URL.EscapedPath(), origin(c.resource), c.resource.EscapedPath())
	}
	token, generation, err := c.currentToken(req.Context())
	if err != nil {
		closeBody(req)
		return nil, err
	}
	resp, err := c.send(req, req.Body, token)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		// The recovered token was accepted, so a later 401 can be recovered from again.
		c.recovered.CompareAndSwap(generation, 0)
		return resp, nil
	}
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		c.recoverTokens(req.Context(), generation)
		return resp, nil
	}
	// Not drained: the server may keep the body open.
	resp.Body.Close()

	token, generation, err = c.refreshAfter(req.Context(), generation)
	if err != nil {
		return nil, err
	}
	var body io.ReadCloser
	if req.GetBody != nil {
		if body, err = req.GetBody(); err != nil {
			return nil, err
		}
	}
	resp, err = c.send(req, body, token)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		// The fresh token was rejected too; drop it so Connect signs in again.
		c.discardTokens(req.Context(), generation)
	}
	return resp, err
}

// closeBody closes the body of a request that won't be sent, as http.Client does.
func closeBody(req *http.Request) {
	if req.Body != nil {
		req.Body.Close()
	}
}

// recoverTokens replaces the tokens the resource rejected when the request itself can't be
// resent. Tokens that are rejected after that are dropped, as they are when Do can retry.
func (c *KindeAgentClient) recoverTokens(ctx context.Context, generation uint64) {
	// The caller gets the 401 either way; after a failure the next request or Connect tries again.
	_, _, _ = c.runLocked(ctx, func() (string, uint64, error) {
		if c.generation == generation && c.recovered.Load() == generation {
			return "", 0, c.clearTokensLocked()
		}
		token, next, err := c.refreshAfterLocked(ctx, generation)
		if err == nil {
			c.recovered.Store(next)
		}
		return token, next, err
	})
}

// runLocked runs fn with the lock held. If ctx ends first, it returns and fn finishes in the
// background, so a refresh that has started still saves its tokens.
func (c *KindeAgentClient) runLocked(ctx context.Context, fn func() (string, uint64, error)) (string, uint64, error) {
	type result struct {
		token      string
		generation uint64
		err        error
	}
	if err := c.mu.lock(ctx); err != nil {
		return "", 0, err
	}
	done := make(chan result, 1)
	go func() {
		defer c.mu.unlock()
		token, generation, err := fn()
		done <- result{token, generation, err}
	}()
	select {
	case r := <-done:
		return r.token, r.generation, r.err
	case <-ctx.Done():
		return "", 0, ctx.Err()
	}
}

// discardTokens clears the tokens the resource rejected, unless a newer generation replaced
// them. A failed delete can't be returned next to the 401 response, but the tokens aren't
// loaded again, and the next sign-in overwrites them or reports the storage error.
func (c *KindeAgentClient) discardTokens(ctx context.Context, generation uint64) {
	if c.mu.lock(ctx) != nil {
		return // the next 401 drops them
	}
	defer c.mu.unlock()
	if c.generation == generation {
		_ = c.clearTokensLocked()
	}
}

func (c *KindeAgentClient) send(req *http.Request, body io.ReadCloser, token string) (*http.Response, error) {
	out := req.Clone(req.Context())
	out.Body = body
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	out.Header.Set("Authorization", "Bearer "+token)
	return c.resourceClient.Do(out)
}

// Disconnect revokes the tokens, if the authorization server has a revocation endpoint, and
// clears them from storage.
// With forget, the dynamic client registration is cleared too.
func (c *KindeAgentClient) Disconnect(ctx context.Context, forget bool) error {
	if err := c.mu.lock(ctx); err != nil {
		return err
	}
	defer c.mu.unlock()
	// Discovering again could switch to another issuer, leaving the current grant active and stored.
	if c.metadata == nil {
		if err := c.ensureMetadataLocked(ctx); err != nil {
			return err
		}
	}
	// Stored tokens are revoked whatever scopes they were requested with.
	var errs []error
	stored := c.replacementLocked()
	if c.tokens == nil {
		stored = c.readTokens()
	} else {
		errs = append(errs, c.revokeLocked(ctx, c.tokens))
	}
	if stored != nil {
		if _, ok := c.identityForTokensLocked(stored); !ok {
			// Clearing them would leave them valid at the authorization server.
			c.dropTokensLocked()
			return errors.Join(append(errs, fmt.Errorf("stored tokens were issued to client %q, not the configured one; disconnect with the configuration used to sign in", stored.ClientID))...)
		}
		errs = append(errs, c.revokeLocked(ctx, stored))
	}
	// A token left in storage would be loaded again by the next Connect.
	if err := c.deleteTokensLocked(); err != nil {
		errs = append(errs, err)
	}
	if forget {
		if err := c.storage.DeleteKey(c.registrationKey()); err != nil {
			errs = append(errs, fmt.Errorf("failed to clear the client registration: %w", err))
		}
	}
	return errors.Join(errs...)
}

// revokeLocked revokes tokens if the authorization server has a revocation endpoint.
func (c *KindeAgentClient) revokeLocked(ctx context.Context, tokens *storedTokens) error {
	identity, ok := c.identityForTokensLocked(tokens)
	if !ok || c.metadata.RevocationEndpoint == "" {
		return nil
	}
	form := url.Values{"token": {tokens.AccessToken}, "token_type_hint": {"access_token"}}
	if tokens.RefreshToken != "" {
		form = url.Values{"token": {tokens.RefreshToken}, "token_type_hint": {"refresh_token"}}
	}
	resp, err := c.postForm(ctx, c.metadata.RevocationEndpoint, identity, form)
	if err != nil {
		return fmt.Errorf("failed to revoke tokens: %w", err)
	}
	defer resp.Body.Close()
	// RFC 7009 answers 200 whatever the token's state, so anything else (401, 503, or a
	// redirect, which isn't followed) means the token may still be valid.
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to revoke tokens: %w", newOAuthError(resp))
	}
	return nil
}

// TokenInfo returns details of the current tokens, if Connect has loaded any.
func (c *KindeAgentClient) TokenInfo() (TokenInfo, bool) {
	tokens := c.published.Load()
	if tokens == nil {
		return TokenInfo{}, false
	}
	return TokenInfo{ClientID: tokens.ClientID, Scopes: strings.Fields(tokens.Scope), ExpiresAt: tokens.ExpiresAt}, true
}

func (c *KindeAgentClient) currentToken(ctx context.Context) (string, uint64, error) {
	return c.runLocked(ctx, func() (string, uint64, error) {
		if err := c.ensureMetadataLocked(ctx); err != nil {
			return "", 0, err
		}
		if !c.loadTokensLocked() {
			return "", 0, ErrLoginRequired
		}
		if c.expiringLocked() {
			if err := c.refreshLocked(ctx); err != nil {
				return "", 0, err
			}
		} else if c.unsaved {
			_ = c.persistTokensLocked() // the tokens still work, and the next call tries again
		}
		return c.tokens.AccessToken, c.generation, nil
	})
}

// refreshAfter refreshes the token the resource rejected, unless another request already did
// since generation was read. It returns the token to retry with and its generation.
func (c *KindeAgentClient) refreshAfter(ctx context.Context, generation uint64) (string, uint64, error) {
	return c.runLocked(ctx, func() (string, uint64, error) {
		return c.refreshAfterLocked(ctx, generation)
	})
}

func (c *KindeAgentClient) refreshAfterLocked(ctx context.Context, generation uint64) (string, uint64, error) {
	// Loading tokens also starts a new generation: they aren't the ones that were rejected.
	if !c.loadTokensLocked() {
		return "", 0, ErrLoginRequired
	}
	replaced := c.generation != generation
	if replaced && !c.expiringLocked() {
		return c.tokens.AccessToken, c.generation, nil
	}
	if err := c.refreshLocked(ctx); err != nil {
		if !replaced && errors.Is(err, ErrLoginRequired) && c.tokens != nil {
			// No refresh token: drop the rejected token so Connect signs in again.
			err = errors.Join(err, c.clearTokensLocked())
		}
		return "", 0, err
	}
	return c.tokens.AccessToken, c.generation, nil
}

// ensureMetadataLocked discovers the authorization server, caching it for 5 minutes. When a
// re-discovery fails, the previously validated metadata stays in use for another period.
func (c *KindeAgentClient) ensureMetadataLocked(ctx context.Context) error {
	if c.metadata != nil && c.now().Sub(c.metadataAt) < metadataCacheTTL {
		return nil
	}
	metadata, resourceID, err := c.discoverLocked(ctx)
	if err != nil {
		if c.metadata != nil {
			c.metadataAt = c.now()
			return nil
		}
		return err
	}
	if c.metadata != nil && (c.metadata.Issuer != metadata.Issuer || c.resourceID != resourceID) {
		// The grant was issued by another server or for another audience. The new generation
		// keeps a late 401 for it from clearing tokens that belong to the new one.
		c.dropTokensLocked()
	}
	c.metadata, c.resourceID, c.metadataAt = metadata, resourceID, c.now()
	return nil
}

// discoverLocked returns the authorization server metadata and the protected resource
// identifier, which may be a parent of ResourceURL.
func (c *KindeAgentClient) discoverLocked(ctx context.Context) (*AuthorizationServerMetadata, string, error) {
	prm, err := discoverProtectedResource(ctx, c.httpClient, c.resource)
	if err != nil {
		return nil, "", err
	}
	metadata, err := discoverAuthorizationServer(ctx, c.httpClient, prm.AuthorizationServers[0])
	if err != nil {
		return nil, "", err
	}
	return metadata, prm.Resource, nil
}

func (c *KindeAgentClient) loginLocked(ctx context.Context) error {
	if c.cfg.OpenBrowser == nil {
		return fmt.Errorf("%w: OpenBrowser is required to sign in", ErrLoginRequired)
	}
	for attempt := 0; ; attempt++ {
		identity, err := c.authorizeLocked(ctx, attempt > 0)
		var oauthErr *OAuthError
		if err != nil && errors.As(err, &oauthErr) && oauthErr.Code == "invalid_client" {
			if identity.dynamic && attempt == 0 {
				// The registration expired or was removed: register again and re-authorize once.
				_ = c.storage.DeleteKey(c.registrationKey())
				continue
			}
			if identity.id == c.cfg.ClientMetadataURL {
				return fmt.Errorf("%w (is the client metadata host in the application's Trusted agent hosts?)", err)
			}
		}
		return err
	}
}

// authorizeLocked runs one authorization code + PKCE round trip through the loopback redirect.
// With register, a dynamic client registers again even if a registration is stored.
func (c *KindeAgentClient) authorizeLocked(ctx context.Context, register bool) (clientIdentity, error) {
	loopback, err := startLoopback(c.cfg.RedirectURI)
	if err != nil {
		return clientIdentity{}, err
	}
	defer loopback.close()

	identity, err := c.identityForLoginLocked(ctx, loopback.redirectURI, register)
	if err != nil {
		return identity, err
	}
	state, err := randomString()
	if err != nil {
		return identity, err
	}
	verifier := oauth2.GenerateVerifier()
	authURL, err := c.authorizationURL(identity, loopback.redirectURI, state, verifier)
	if err != nil {
		return identity, err
	}
	if err := c.cfg.OpenBrowser(authURL); err != nil {
		return identity, fmt.Errorf("failed to open the browser: %w", err)
	}
	code, err := loopback.wait(ctx, state, c.metadata.Issuer)
	if err != nil {
		return identity, err
	}
	resp, err := c.tokenRequestLocked(ctx, identity, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {loopback.redirectURI},
		"code_verifier": {verifier},
		"resource":      {c.resourceID},
	})
	if err != nil {
		return identity, err
	}
	return identity, c.saveTokensLocked(identity, resp, c.resourceID, nil)
}

func (c *KindeAgentClient) authorizationURL(identity clientIdentity, redirectURI, state, verifier string) (string, error) {
	u, err := url.Parse(c.metadata.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", identity.id)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(c.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", oauth2.S256ChallengeFromVerifier(verifier))
	q.Set("code_challenge_method", "S256")
	q.Set("resource", c.resourceID)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// requestedScope is the scope this client asks for, sorted so it compares regardless of order.
func (c *KindeAgentClient) requestedScope() string {
	scopes := slices.Clone(c.cfg.Scopes)
	slices.Sort(scopes)
	return strings.Join(slices.Compact(scopes), " ")
}

// refreshLocked replaces the tokens, with ones another client sharing the storage already
// refreshed if there are any: refreshing again could reuse a rotated refresh token.
//
// The request isn't cancelled with ctx, as the server may already have rotated the refresh
// token. authClient's timeout still applies.
func (c *KindeAgentClient) refreshLocked(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	if replacement := c.replacementLocked(); replacement != nil && c.usableLocked(replacement) {
		newAccessToken := replacement.AccessToken != c.tokens.AccessToken
		c.setTokensLocked(replacement)
		// The old access token may have been rejected, so a new refresh token alone isn't enough.
		if newAccessToken && !c.expiringLocked() {
			return nil
		}
	}
	if c.tokens == nil || c.tokens.RefreshToken == "" {
		return ErrLoginRequired
	}
	identity, ok := c.identityForTokensLocked(c.tokens)
	if !ok {
		return ErrLoginRequired
	}
	resp, err := c.tokenRequestLocked(ctx, identity, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {c.tokens.RefreshToken},
		"resource":      {c.tokens.Resource},
	})
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) {
		switch oauthErr.Code {
		case "invalid_grant":
			if replacement := c.replacementLocked(); replacement != nil && c.usableLocked(replacement) {
				// Another client refreshed first.
				return c.refreshLocked(ctx)
			}
			// Revoked, expired, or the application was deleted.
			return errors.Join(fmt.Errorf("%w: %w", ErrLoginRequired, err), c.clearTokensLocked())
		case "invalid_client":
			// Only forget the stored registration if it's the one that was refused.
			if reg := c.loadRegistration(); reg != nil && reg.ClientID == identity.id {
				_ = c.storage.DeleteKey(c.registrationKey())
			}
			return errors.Join(fmt.Errorf("%w: %w", ErrLoginRequired, err), c.clearTokensLocked())
		}
	}
	if err != nil {
		return err
	}
	return c.saveTokensLocked(identity, resp, c.tokens.Resource, c.tokens)
}

// identityForLoginLocked picks CIMD, then a pre-registered client, then DCR.
func (c *KindeAgentClient) identityForLoginLocked(ctx context.Context, redirectURI string, register bool) (clientIdentity, error) {
	if identity, ok := c.staticIdentity(); ok {
		return identity, nil
	}
	if c.metadata.RegistrationEndpoint == "" {
		return clientIdentity{}, fmt.Errorf("authorization server supports neither client ID metadata documents nor registration; configure ClientID")
	}
	reg := c.loadRegistration()
	expiring := reg != nil && reg.ClientSecretExpiresAt != 0 &&
		time.Unix(reg.ClientSecretExpiresAt, 0).Before(c.now().Add(reregisterBeforeExpiry))
	if register || reg == nil || expiring || reg.RedirectURI != redirectURI {
		var err error
		if reg, err = c.registerLocked(ctx, redirectURI); err != nil {
			return clientIdentity{dynamic: true}, err
		}
	}
	return registrationIdentity(reg), nil
}

// identityForTokensLocked returns the identity tokens were issued to, which isn't necessarily
// the one a new login would pick (CIMD may have fallen back to DCR), without registering.
func (c *KindeAgentClient) identityForTokensLocked(tokens *storedTokens) (clientIdentity, bool) {
	switch {
	case tokens.ClientID == "":
		return clientIdentity{}, false
	case tokens.Registration != nil:
		return registrationIdentity(tokens.Registration), true
	case tokens.ClientID == c.cfg.ClientMetadataURL:
		return clientIdentity{id: tokens.ClientID, authMethod: "none"}, true
	case tokens.ClientID == c.cfg.ClientID:
		return c.preRegisteredIdentity(), true
	}
	return clientIdentity{}, false
}

func (c *KindeAgentClient) staticIdentity() (clientIdentity, bool) {
	if c.cfg.ClientMetadataURL != "" && c.metadata.ClientIDMetadataDocumentSupported {
		return clientIdentity{id: c.cfg.ClientMetadataURL, authMethod: "none"}, true
	}
	if c.cfg.ClientID != "" {
		return c.preRegisteredIdentity(), true
	}
	return clientIdentity{}, false
}

func (c *KindeAgentClient) preRegisteredIdentity() clientIdentity {
	identity := clientIdentity{id: c.cfg.ClientID, secret: c.cfg.ClientSecret, authMethod: "none"}
	if c.cfg.ClientSecret != "" {
		identity.authMethod = c.cfg.ClientAuthMethod
	}
	return identity
}

func registrationIdentity(reg *storedRegistration) clientIdentity {
	return clientIdentity{id: reg.ClientID, secret: reg.ClientSecret, authMethod: reg.TokenEndpointAuthMethod, dynamic: true, registration: reg}
}

// registerLocked performs RFC 7591 registration. It asks for "none", the right method for a
// public native client, and then honours what comes back: Kinde always issues a secret.
func (c *KindeAgentClient) registerLocked(ctx context.Context, redirectURI string) (*storedRegistration, error) {
	body, err := json.Marshal(map[string]any{
		"redirect_uris":              []string{redirectURI},
		"client_name":                c.cfg.ClientName,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.metadata.RegistrationEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client registration failed: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotFound:
		_ = c.storage.DeleteKey(c.registrationKey())
		return nil, errors.Join(
			fmt.Errorf("client registration failed: the authorization server no longer exists (was the application deleted?): %w", newOAuthError(resp)),
			c.clearTokensLocked(),
		)
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, fmt.Errorf("client registration failed: too many registrations, try again later: %w", newOAuthError(resp))
	case resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK:
		// invalid_redirect_uri's description names the host to add to Trusted agent hosts.
		return nil, fmt.Errorf("client registration failed: %w", newOAuthError(resp))
	}

	var reg storedRegistration
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&reg); err != nil {
		return nil, fmt.Errorf("invalid client registration response: %w", err)
	}
	if reg.ClientID == "" {
		return nil, fmt.Errorf("client registration response has no client_id")
	}
	if reg.TokenEndpointAuthMethod == "" {
		// RFC 7591 §2: the default is client_secret_basic.
		reg.TokenEndpointAuthMethod = "client_secret_basic"
		if reg.ClientSecret == "" {
			reg.TokenEndpointAuthMethod = "none"
		}
	}
	reg.RedirectURI = redirectURI
	data, err := json.Marshal(reg)
	if err != nil {
		return nil, err
	}
	if err := c.storage.SetKey(c.registrationKey(), data); err != nil {
		return nil, fmt.Errorf("failed to store client registration: %w", err)
	}
	return &reg, nil
}

func (c *KindeAgentClient) loadRegistration() *storedRegistration {
	data, err := c.storage.GetKey(c.registrationKey())
	if err != nil {
		return nil
	}
	var reg storedRegistration
	if json.Unmarshal(data, &reg) != nil || reg.ClientID == "" {
		return nil
	}
	return &reg
}

// postForm sends a form to a token or revocation endpoint with the client's authentication.
func (c *KindeAgentClient) postForm(ctx context.Context, endpoint string, identity clientIdentity, form url.Values) (*http.Response, error) {
	switch identity.authMethod {
	case "client_secret_basic":
	case "client_secret_post":
		form.Set("client_id", identity.id)
		form.Set("client_secret", identity.secret)
	default:
		form.Set("client_id", identity.id)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	if identity.authMethod == "client_secret_basic" {
		req.SetBasicAuth(url.QueryEscape(identity.id), url.QueryEscape(identity.secret))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return c.authClient.Do(req)
}

func (c *KindeAgentClient) tokenRequestLocked(ctx context.Context, identity clientIdentity, form url.Values) (*tokenResponse, error) {
	resp, err := c.postForm(ctx, c.metadata.TokenEndpoint, identity, form)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, newOAuthError(resp)
	}
	// There is no id_token on Kinde's scoped issuer, and none is expected.
	var tr tokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&tr); err != nil {
		return nil, fmt.Errorf("invalid token response: %w", err)
	}
	if tr.AccessToken == "" {
		return nil, fmt.Errorf("token response has no access_token")
	}
	return &tr, nil
}

// saveTokensLocked stores resp. On a refresh, previous supplies the refresh token and scope
// when the server didn't return new ones; on a new grant, an omitted scope is the requested one.
func (c *KindeAgentClient) saveTokensLocked(identity clientIdentity, resp *tokenResponse, resource string, previous *storedTokens) error {
	tokens := &storedTokens{
		AccessToken:    resp.AccessToken,
		RefreshToken:   resp.RefreshToken,
		Scope:          resp.Scope,
		ClientID:       identity.id,
		Resource:       resource,
		RequestedScope: c.requestedScope(),
		Registration:   identity.registration,
	}
	if previous != nil {
		if tokens.RefreshToken == "" {
			tokens.RefreshToken = previous.RefreshToken
		}
		if tokens.Scope == "" {
			tokens.Scope = previous.Scope
		}
	} else if tokens.Scope == "" {
		tokens.Scope = strings.Join(c.cfg.Scopes, " ")
	}
	if resp.ExpiresIn > 0 {
		tokens.ExpiresAt = c.now().Add(time.Duration(resp.ExpiresIn) * time.Second)
	}
	// Keep the new tokens in memory even if storing them fails: a rotated refresh token may
	// have invalidated the previous one.
	c.setTokensLocked(tokens)
	return c.persistTokensLocked()
}

// persistTokensLocked stores the tokens in memory. After a failure, Connect tries again.
func (c *KindeAgentClient) persistTokensLocked() error {
	c.unsaved = true
	data, err := json.Marshal(c.tokens)
	if err != nil {
		return err
	}
	if err := c.storage.SetKey(c.tokenKey(), data); err != nil {
		return fmt.Errorf("failed to store tokens: %w", err)
	}
	c.unsaved = false
	if c.staleKey == c.tokenKey() {
		c.staleKey = ""
	}
	return nil
}

// loadTokensLocked loads stored tokens, ignoring discarded ones that couldn't be deleted and
// ones issued to a client this configuration can't act for, for another resource, or
// requested with other scopes.
func (c *KindeAgentClient) loadTokensLocked() bool {
	if c.tokens != nil {
		return true
	}
	if c.staleKey == c.tokenKey() {
		return false
	}
	tokens := c.readTokens()
	if tokens == nil || !c.usableLocked(tokens) {
		return false
	}
	c.setTokensLocked(tokens)
	return true
}

func (c *KindeAgentClient) usableLocked(tokens *storedTokens) bool {
	_, ok := c.identityForTokensLocked(tokens)
	return ok && tokens.Resource == c.resourceID && tokens.RequestedScope == c.requestedScope()
}

// replacementLocked returns the stored tokens if another client sharing the storage replaced
// the ones in memory.
func (c *KindeAgentClient) replacementLocked() *storedTokens {
	if c.tokens == nil || c.unsaved {
		return nil
	}
	stored := c.readTokens()
	if stored == nil || stored.AccessToken == c.tokens.AccessToken && stored.RefreshToken == c.tokens.RefreshToken {
		return nil
	}
	return stored
}

// readTokens returns the stored tokens for this issuer and resource, whichever client they were issued to.
func (c *KindeAgentClient) readTokens() *storedTokens {
	data, err := c.storage.GetKey(c.tokenKey())
	if err != nil {
		return nil
	}
	var tokens storedTokens
	if json.Unmarshal(data, &tokens) != nil || tokens.AccessToken == "" {
		return nil
	}
	return &tokens
}

// setTokensLocked starts a new generation. Tokens aren't modified after they're set.
func (c *KindeAgentClient) setTokensLocked(tokens *storedTokens) {
	c.tokens = tokens
	c.generation++
	c.published.Store(tokens)
}

func (c *KindeAgentClient) dropTokensLocked() {
	c.setTokensLocked(nil)
	c.unsaved = false
}

// clearTokensLocked drops the tokens from memory and storage, but keeps stored ones that
// replaced them.
func (c *KindeAgentClient) clearTokensLocked() error {
	if c.replacementLocked() != nil {
		c.dropTokensLocked()
		return nil
	}
	return c.deleteTokensLocked()
}

// deleteTokensLocked drops the tokens from memory and whatever is stored. If that can't be
// deleted, it still isn't loaded again.
func (c *KindeAgentClient) deleteTokensLocked() error {
	c.dropTokensLocked()
	key := c.tokenKey()
	if err := c.storage.DeleteKey(key); err != nil {
		c.staleKey = key
		return fmt.Errorf("failed to clear stored tokens: %w", err)
	}
	if c.staleKey == key {
		c.staleKey = ""
	}
	return nil
}

// expiringLocked reports whether the access token should be replaced now: shortly before it
// expires when it can be refreshed, otherwise only once it has expired.
func (c *KindeAgentClient) expiringLocked() bool {
	if c.tokens.ExpiresAt.IsZero() {
		return false
	}
	window := refreshBeforeExpiry
	if c.tokens.RefreshToken == "" {
		window = 0
	}
	return !c.now().Add(window).Before(c.tokens.ExpiresAt)
}

// Tokens are keyed by (issuer, resource) and the registration by (issuer, configured redirect
// URI). Login also checks the actual redirect URI, whose port may be ephemeral. Keys are hashed
// so they're safe for any keyring backend.
func (c *KindeAgentClient) tokenKey() string {
	return "kinde_agent_tokens_" + storageHash(c.metadata.Issuer, c.cfg.ResourceURL)
}

func (c *KindeAgentClient) registrationKey() string {
	return "kinde_agent_registration_" + storageHash(c.metadata.Issuer, c.cfg.RedirectURI)
}

func storageHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
