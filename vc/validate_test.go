package vc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwt"
	ssi "github.com/nuts-foundation/go-did"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var validationIssuanceDate = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// atValidationTime validates at a time at which the test credentials and presentations are valid.
var atValidationTime = WithValidAt(validationIssuanceDate.Add(time.Hour), 0)

// jsonLDProof returns a JSON-LD proof with the given 'created' and 'expires' values (omitted when empty).
func jsonLDProof(created, expires string) map[string]any {
	proof := map[string]any{"type": "JsonWebSignature2020", "proofPurpose": "assertionMethod", "verificationMethod": "did:example:issuer#key-1", "jws": "e30..e30"}
	if created != "" {
		proof["created"] = created
	}
	if expires != "" {
		proof["expires"] = expires
	}
	return proof
}

func validJSONLDCredential() VerifiableCredential {
	expirationDate := validationIssuanceDate.Add(24 * time.Hour)
	return VerifiableCredential{
		Context:           []ssi.URI{VCContextV1URI()},
		Type:              []ssi.URI{VerifiableCredentialTypeV1URI()},
		Issuer:            ssi.MustParseURI("did:example:issuer"),
		IssuanceDate:      validationIssuanceDate,
		ExpirationDate:    &expirationDate,
		CredentialSubject: []map[string]any{{"id": "did:example:subject"}},
	}
}

// jwtClaims returns the claims of a valid JWT credential. The 'vc' claim holds no properties that conflict with the claims.
func jwtClaims() map[string]any {
	return map[string]any{
		jwt.IssuerKey:     "did:example:issuer",
		jwt.SubjectKey:    "did:example:subject",
		jwt.JwtIDKey:      "did:example:issuer#1",
		jwt.NotBeforeKey:  validationIssuanceDate.Unix(),
		jwt.ExpirationKey: validationIssuanceDate.Add(24 * time.Hour).Unix(),
		"vc": map[string]any{
			"@context":          []any{VCContextV1URI().String()},
			"type":              []any{VerifiableCredentialType},
			"credentialSubject": map[string]any{"name": "Alice"},
		},
	}
}

func signJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	token := jwt.New()
	for name, value := range claims {
		require.NoError(t, token.Set(name, value))
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), key))
	require.NoError(t, err)
	return string(signed)
}

func parseJWTCredentialWith(t *testing.T, modify func(claims map[string]any, vc map[string]any)) VerifiableCredential {
	t.Helper()
	claims := jwtClaims()
	modify(claims, claims["vc"].(map[string]any))
	credential, err := ParseVerifiableCredential(signJWT(t, claims))
	require.NoError(t, err)
	return *credential
}

func TestVerifiableCredential_Validate(t *testing.T) {
	t.Run("ok - JSON-LD", func(t *testing.T) {
		assert.NoError(t, validJSONLDCredential().Validate(atValidationTime))
	})
	t.Run("ok - JSON-LD with proof dates", func(t *testing.T) {
		credential := validJSONLDCredential()
		credential.Proof = []any{jsonLDProof("2026-01-01T12:00:00Z", "2026-01-01T14:00:00Z")}
		assert.NoError(t, credential.Validate(atValidationTime))
	})
	t.Run("ok - JWT", func(t *testing.T) {
		credential := parseJWTCredentialWith(t, func(map[string]any, map[string]any) {})
		assert.NoError(t, credential.Validate(atValidationTime))
	})
	t.Run("ok - JWT with null properties", func(t *testing.T) {
		credential := parseJWTCredentialWith(t, func(claims map[string]any, vc map[string]any) {
			vc["id"] = nil
			vc["issuer"] = nil
			vc["expirationDate"] = nil
			vc["credentialSubject"] = map[string]any{"id": nil}
		})
		assert.NoError(t, credential.Validate(atValidationTime))
	})
	t.Run("ok - JWT with properties that match the claims", func(t *testing.T) {
		credential := parseJWTCredentialWith(t, func(claims map[string]any, vc map[string]any) {
			vc["id"] = "did:example:issuer#1"
			vc["issuer"] = "did:example:issuer"
			// same second as 'nbf', with fractional seconds
			vc["issuanceDate"] = "2026-01-01T12:00:00.123Z"
			vc["expirationDate"] = "2026-01-02T13:00:00+01:00"
			vc["credentialSubject"] = []any{map[string]any{"id": "did:example:subject"}}
		})
		assert.NoError(t, credential.Validate(atValidationTime))
	})
	t.Run("ok - W3C example", func(t *testing.T) {
		credential, err := ParseVerifiableCredential(strings.ReplaceAll(jwtCredential, "\n", ""))
		require.NoError(t, err)
		// valid between its 'nbf' (1541493724) and 'exp' (1573029723)
		assert.NoError(t, credential.Validate(WithValidAt(time.Unix(1541493724+60, 0), 0)))
	})
	t.Run("validates at the current time by default", func(t *testing.T) {
		credential := validJSONLDCredential()
		assert.EqualError(t, credential.Validate(), "invalid credential: not valid at the given time")

		issuanceDate := time.Now().Add(-time.Hour)
		expirationDate := time.Now().Add(time.Hour)
		credential.IssuanceDate = issuanceDate
		credential.ExpirationDate = &expirationDate
		assert.NoError(t, credential.Validate())
	})
	t.Run("proof with a malformed date", func(t *testing.T) {
		credential := validJSONLDCredential()
		credential.Proof = []any{jsonLDProof("yesterday", "")}
		err := credential.Validate(atValidationTime)
		assert.ErrorIs(t, err, ErrInvalidCredential)
		assert.ErrorContains(t, err, "invalid credential: invalid proof: ")
	})

	type testCase struct {
		name       string
		credential func(t *testing.T) VerifiableCredential
		options    []ValidationOption
		error      string
	}
	jsonLD := func(modify func(credential *VerifiableCredential)) func(t *testing.T) VerifiableCredential {
		return func(t *testing.T) VerifiableCredential {
			credential := validJSONLDCredential()
			modify(&credential)
			return credential
		}
	}
	jwtCredentialWith := func(modify func(claims map[string]any, vc map[string]any)) func(t *testing.T) VerifiableCredential {
		return func(t *testing.T) VerifiableCredential {
			return parseJWTCredentialWith(t, modify)
		}
	}
	testCases := []testCase{
		{
			name:       "missing VC context",
			credential: jsonLD(func(c *VerifiableCredential) { c.Context = nil }),
			error:      "@context must contain https://www.w3.org/2018/credentials/v1",
		},
		{
			name:       "missing VerifiableCredential type",
			credential: jsonLD(func(c *VerifiableCredential) { c.Type = []ssi.URI{ssi.MustParseURI("Other")} }),
			error:      "type must contain VerifiableCredential",
		},
		{
			name:       "missing issuer",
			credential: jsonLD(func(c *VerifiableCredential) { c.Issuer = ssi.URI{} }),
			error:      "issuer is missing",
		},
		{
			name:       "missing issuanceDate",
			credential: jsonLD(func(c *VerifiableCredential) { c.IssuanceDate = time.Time{} }),
			error:      "issuanceDate is missing",
		},
		{
			name: "expirationDate before issuanceDate",
			credential: jsonLD(func(c *VerifiableCredential) {
				expirationDate := c.IssuanceDate.Add(-time.Second)
				c.ExpirationDate = &expirationDate
			}),
			error: "expirationDate is before issuanceDate",
		},
		{
			name:       "missing credentialSubject",
			credential: jsonLD(func(c *VerifiableCredential) { c.CredentialSubject = nil }),
			error:      "credentialSubject is missing",
		},
		{
			name:       "null credentialSubject",
			credential: jsonLD(func(c *VerifiableCredential) { c.CredentialSubject = append(c.CredentialSubject, nil) }),
			error:      "credentialSubject must not be null",
		},
		{
			name: "JWT 'sub' does not match credentialSubject.id",
			credential: jwtCredentialWith(func(_ map[string]any, vc map[string]any) {
				vc["credentialSubject"] = map[string]any{"id": "did:example:other"}
			}),
			error: "JWT 'sub' claim (did:example:subject) does not match credentialSubject.id (did:example:other)",
		},
		{
			name: "JWT 'sub' does not match one of the credentialSubject IDs",
			credential: jwtCredentialWith(func(_ map[string]any, vc map[string]any) {
				vc["credentialSubject"] = []any{map[string]any{"id": "did:example:subject"}, map[string]any{"id": "did:example:other"}}
			}),
			error: "JWT 'sub' claim (did:example:subject) does not match credentialSubject.id (did:example:other)",
		},
		{
			name: "JWT 'sub' and a credentialSubject.id that is not a string",
			credential: jwtCredentialWith(func(_ map[string]any, vc map[string]any) {
				vc["credentialSubject"] = map[string]any{"id": true}
			}),
			error: "JWT 'sub' claim (did:example:subject) does not match credentialSubject.id (true)",
		},
		{
			name: "JWT 'iss' does not match issuer",
			credential: jwtCredentialWith(func(_ map[string]any, vc map[string]any) {
				vc["issuer"] = "did:example:other"
			}),
			error: "JWT 'iss' claim (did:example:issuer) does not match issuer (did:example:other)",
		},
		{
			name: "JWT 'jti' does not match id",
			credential: jwtCredentialWith(func(_ map[string]any, vc map[string]any) {
				vc["id"] = "did:example:issuer#2"
			}),
			error: "JWT 'jti' claim (did:example:issuer#1) does not match id (did:example:issuer#2)",
		},
		{
			name: "JWT 'nbf' does not match issuanceDate",
			credential: jwtCredentialWith(func(_ map[string]any, vc map[string]any) {
				vc["issuanceDate"] = "2026-01-01T12:00:01Z"
			}),
			error: "JWT 'nbf' claim (2026-01-01T12:00:00Z) does not match issuanceDate (2026-01-01T12:00:01Z)",
		},
		{
			name: "JWT 'exp' does not match expirationDate",
			credential: jwtCredentialWith(func(_ map[string]any, vc map[string]any) {
				vc["expirationDate"] = "2027-01-01T12:00:00Z"
			}),
			error: "JWT 'exp' claim (2026-01-02T12:00:00Z) does not match expirationDate (2027-01-01T12:00:00Z)",
		},
		{
			name: "proof created after the given time",
			credential: jsonLD(func(c *VerifiableCredential) {
				c.Proof = []any{jsonLDProof("2026-01-01T14:00:00Z", "")}
			}),
			error: "proof is created after the given time",
		},
		{
			name: "proof expired at the given time",
			credential: jsonLD(func(c *VerifiableCredential) {
				c.Proof = []any{jsonLDProof("2026-01-01T12:00:00Z", "2026-01-01T12:30:00Z")}
			}),
			error: "proof is expired at the given time",
		},
		{
			name:       "not valid at the given time",
			credential: jsonLD(func(*VerifiableCredential) {}),
			options:    []ValidationOption{WithValidAt(validationIssuanceDate.Add(48*time.Hour), time.Minute)},
			error:      "not valid at the given time",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.credential(t).Validate(append([]ValidationOption{atValidationTime}, tc.options...)...)

			assert.ErrorIs(t, err, ErrInvalidCredential)
			assert.EqualError(t, err, "invalid credential: "+tc.error)
		})
	}
}

func TestVerifiablePresentation_Validate(t *testing.T) {
	validJSONLDPresentation := func() VerifiablePresentation {
		return VerifiablePresentation{
			Context:              []ssi.URI{VCContextV1URI()},
			Type:                 []ssi.URI{VerifiablePresentationTypeV1URI()},
			VerifiableCredential: []VerifiableCredential{validJSONLDCredential()},
		}
	}
	jwtPresentationWithClaims := func(t *testing.T, vp map[string]any, extraClaims map[string]any) VerifiablePresentation {
		credential := signJWT(t, jwtClaims())
		claims := map[string]any{
			jwt.IssuerKey:     "did:example:subject",
			jwt.JwtIDKey:      "did:example:subject#1",
			jwt.NotBeforeKey:  validationIssuanceDate.Unix(),
			jwt.ExpirationKey: validationIssuanceDate.Add(2 * time.Hour).Unix(),
			"vp": map[string]any{
				"@context":             []any{VCContextV1URI().String()},
				"type":                 []any{VerifiablePresentationType},
				"verifiableCredential": []any{credential},
			},
		}
		for name, value := range vp {
			claims["vp"].(map[string]any)[name] = value
		}
		for name, value := range extraClaims {
			claims[name] = value
		}
		presentation, err := ParseVerifiablePresentation(signJWT(t, claims))
		require.NoError(t, err)
		return *presentation
	}
	jwtPresentationWith := func(t *testing.T, vp map[string]any) VerifiablePresentation {
		return jwtPresentationWithClaims(t, vp, nil)
	}

	t.Run("ok - JSON-LD", func(t *testing.T) {
		assert.NoError(t, validJSONLDPresentation().Validate(atValidationTime))
	})
	t.Run("ok - JWT", func(t *testing.T) {
		presentation := jwtPresentationWith(t, map[string]any{"holder": "did:example:subject", "id": "did:example:subject#1"})
		assert.NoError(t, presentation.Validate(atValidationTime))
	})
	t.Run("ok - JWT with null properties", func(t *testing.T) {
		presentation := jwtPresentationWith(t, map[string]any{"holder": nil, "id": nil})
		assert.NoError(t, presentation.Validate(atValidationTime))
	})
	t.Run("JWT presentation expired", func(t *testing.T) {
		presentation := jwtPresentationWithClaims(t, nil, map[string]any{jwt.ExpirationKey: validationIssuanceDate.Add(30 * time.Minute).Unix()})
		assert.EqualError(t, presentation.Validate(atValidationTime), "invalid presentation: not valid at the given time")
	})
	t.Run("JWT presentation not yet valid", func(t *testing.T) {
		presentation := jwtPresentationWithClaims(t, nil, map[string]any{jwt.NotBeforeKey: validationIssuanceDate.Add(2 * time.Hour).Unix()})
		assert.EqualError(t, presentation.Validate(atValidationTime), "invalid presentation: not valid at the given time")
	})
	t.Run("JSON-LD presentation proof expired", func(t *testing.T) {
		presentation := validJSONLDPresentation()
		presentation.Proof = []any{jsonLDProof("2026-01-01T12:00:00Z", "2026-01-01T12:30:00Z")}
		assert.EqualError(t, presentation.Validate(atValidationTime), "invalid presentation: proof is expired at the given time")
	})
	t.Run("JSON-LD presentation proof created after the given time", func(t *testing.T) {
		presentation := validJSONLDPresentation()
		presentation.Proof = []any{jsonLDProof("2026-01-01T14:00:00Z", "")}
		assert.EqualError(t, presentation.Validate(atValidationTime), "invalid presentation: proof is created after the given time")
	})
	t.Run("missing VerifiablePresentation type", func(t *testing.T) {
		presentation := validJSONLDPresentation()
		presentation.Type = nil
		err := presentation.Validate(atValidationTime)
		assert.ErrorIs(t, err, ErrInvalidPresentation)
		assert.EqualError(t, err, "invalid presentation: type must contain VerifiablePresentation")
	})
	t.Run("JWT 'iss' does not match holder", func(t *testing.T) {
		presentation := jwtPresentationWith(t, map[string]any{"holder": "did:example:other"})
		assert.EqualError(t, presentation.Validate(atValidationTime), "invalid presentation: JWT 'iss' claim (did:example:subject) does not match holder (did:example:other)")
	})
	t.Run("JWT 'jti' does not match id", func(t *testing.T) {
		presentation := jwtPresentationWith(t, map[string]any{"id": "did:example:subject#2"})
		assert.EqualError(t, presentation.Validate(atValidationTime), "invalid presentation: JWT 'jti' claim (did:example:subject#1) does not match id (did:example:subject#2)")
	})
	t.Run("invalid credential", func(t *testing.T) {
		presentation := validJSONLDPresentation()
		presentation.VerifiableCredential = append(presentation.VerifiableCredential, VerifiableCredential{})
		err := presentation.Validate(atValidationTime)
		assert.ErrorIs(t, err, ErrInvalidPresentation)
		assert.ErrorIs(t, err, ErrInvalidCredential)
		assert.EqualError(t, err, "invalid presentation: verifiableCredential[1]: invalid credential: @context must contain https://www.w3.org/2018/credentials/v1")
	})
	t.Run("credential not valid at the given time", func(t *testing.T) {
		err := validJSONLDPresentation().Validate(WithValidAt(validationIssuanceDate.Add(48*time.Hour), 0))
		assert.EqualError(t, err, "invalid presentation: verifiableCredential[0]: invalid credential: not valid at the given time")
	})
}

// Credentials and presentations created by this library must pass validation, also when dates have sub-second
// precision (JWT date claims only have second precision).
func TestValidate_CreatedJWTs(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := func(_ context.Context, claims map[string]interface{}, headers map[string]interface{}) (string, error) {
		token := jwt.New()
		for name, value := range claims {
			require.NoError(t, token.Set(name, value))
		}
		signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), key))
		return string(signed), err
	}
	credentialID := ssi.MustParseURI("did:example:issuer#1")
	issuanceDate := time.Now().Add(-time.Hour)
	expirationDate := issuanceDate.Add(24 * time.Hour)
	template := VerifiableCredential{
		ID:                &credentialID,
		Context:           []ssi.URI{VCContextV1URI()},
		Type:              []ssi.URI{VerifiableCredentialTypeV1URI(), ssi.MustParseURI("ExampleCredential")},
		Issuer:            ssi.MustParseURI("did:example:issuer"),
		IssuanceDate:      issuanceDate,
		ExpirationDate:    &expirationDate,
		CredentialSubject: []map[string]any{{"id": "did:example:subject", "name": "Alice"}},
	}
	for _, options := range [][]CreateCredentialOption{nil, {WithCredentialSubjectAsObject()}} {
		credential, err := CreateJWTVerifiableCredential(context.Background(), template, signer, options...)
		require.NoError(t, err)
		parsed, err := ParseVerifiableCredential(credential.Raw())
		require.NoError(t, err)
		assert.NoError(t, parsed.Validate(WithValidAt(time.Now(), 0)))

		holder := ssi.MustParseURI("did:example:subject")
		presentation, err := CreateJWTVerifiablePresentation(context.Background(), holder, []VerifiableCredential{*parsed}, PresentationOptions{Holder: &holder}, signer)
		require.NoError(t, err)
		parsedPresentation, err := ParseVerifiablePresentation(presentation.Raw())
		require.NoError(t, err)
		assert.NoError(t, parsedPresentation.Validate(WithValidAt(time.Now(), 0)))
	}
}
