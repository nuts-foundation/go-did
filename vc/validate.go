package vc

import (
	"errors"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwt"
)

// ErrInvalidCredential is returned (wrapped) by VerifiableCredential.Validate when the credential is invalid.
var ErrInvalidCredential = errors.New("invalid credential")

// ErrInvalidPresentation is returned (wrapped) by VerifiablePresentation.Validate when the presentation is invalid.
var ErrInvalidPresentation = errors.New("invalid presentation")

// ValidationOption is an option for VerifiableCredential.Validate and VerifiablePresentation.Validate.
type ValidationOption func(options *validationOptions)

type validationOptions struct {
	validAt time.Time
	skew    time.Duration
}

func newValidationOptions(opts []ValidationOption) validationOptions {
	options := validationOptions{validAt: time.Now()}
	for _, opt := range opts {
		opt(&options)
	}
	return options
}

// WithValidAt sets the time at which the credential or presentation must be valid, and the allowed clock skew.
// Without this option, validation uses the current time and no clock skew. Data from another party can be rejected
// then, e.g. when the issuer's clock runs slightly ahead, so pass a skew when validating such data.
func WithValidAt(t time.Time, skew time.Duration) ValidationOption {
	return func(options *validationOptions) {
		options.validAt = t
		options.skew = skew
	}
}

// Validate checks the content of the credential. It does not verify its proof or signature.
// It checks that:
//   - the required properties are present: the VC context, the VerifiableCredential type, issuer, issuanceDate and
//     at least one credentialSubject (none of them null),
//   - expirationDate is not before issuanceDate,
//   - for JWT credentials, the JWT claims don't conflict with the properties of the 'vc' claim:
//     'sub' with credentialSubject.id, 'iss' with issuer, 'jti' with id, 'nbf' with issuanceDate and 'exp' with
//     expirationDate (dates are compared at second precision). Parsing a JWT credential replaces these properties
//     with the claims, so this conflict can only be detected here.
//   - the credential is valid at the current time, or the time given with WithValidAt: its issuanceDate and
//     expirationDate, and the 'created' and 'expires' dates of its embedded proofs (the 'proof' property, e.g.
//     Data Integrity / Linked Data proofs). Proofs are not verified.
//
// Properties and claims that are null are treated as absent.
//
// Use WithValidAt(time.Now(), skew) when validating data from another party, to allow for clock differences.
func (vc VerifiableCredential) Validate(opts ...ValidationOption) error {
	if err := vc.validate(newValidationOptions(opts)); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidCredential, err)
	}
	return nil
}

func (vc VerifiableCredential) validate(options validationOptions) error {
	if !vc.ContainsContext(VCContextV1URI()) {
		return fmt.Errorf("@context must contain %s", VCContextV1URI())
	}
	if !vc.IsType(VerifiableCredentialTypeV1URI()) {
		return fmt.Errorf("type must contain %s", VerifiableCredentialType)
	}
	if vc.Issuer.String() == "" {
		return errors.New("issuer is missing")
	}
	if vc.IssuanceDate.IsZero() {
		return errors.New("issuanceDate is missing")
	}
	if vc.ExpirationDate != nil && vc.ExpirationDate.Before(vc.IssuanceDate) {
		return errors.New("expirationDate is before issuanceDate")
	}
	if len(vc.CredentialSubject) == 0 {
		return errors.New("credentialSubject is missing")
	}
	for _, credentialSubject := range vc.CredentialSubject {
		if credentialSubject == nil {
			return errors.New("credentialSubject must not be null")
		}
	}
	if vc.token != nil {
		if err := validateCredentialClaims(vc.token); err != nil {
			return err
		}
	}
	if !vc.ValidAt(options.validAt, options.skew) {
		return errors.New("not valid at the given time")
	}
	proofs, err := vc.Proofs()
	if err != nil {
		return fmt.Errorf("invalid proof: %w", err)
	}
	return validateProofDates(proofs, options)
}

// validateProofDates checks that the embedded proofs were created before, and don't expire before, the validation time.
// Proofs without these dates pass.
func validateProofDates(proofs []Proof, options validationOptions) error {
	for _, proof := range proofs {
		if !proof.Created.IsZero() && options.validAt.Add(options.skew).Before(proof.Created) {
			return errors.New("proof is created after the given time")
		}
		if proof.Expires != nil && options.validAt.Add(-options.skew).After(*proof.Expires) {
			return errors.New("proof is expired at the given time")
		}
	}
	return nil
}

// property returns the value of the given property of the inner 'vc' or 'vp' object. A null value is treated as absent.
func property(inner map[string]any, name string) (any, bool) {
	value, present := inner[name]
	return value, present && value != nil
}

// validateCredentialClaims checks that the registered JWT claims don't conflict with the properties in the 'vc' claim.
func validateCredentialClaims(token jwt.Token) error {
	var inner map[string]any
	if err := token.Get("vc", &inner); err != nil {
		// no (object) 'vc' claim; nothing to compare
		return nil
	}
	if sub, ok := token.Subject(); ok {
		for _, credentialSubject := range asList(inner["credentialSubject"]) {
			subject, isObject := credentialSubject.(map[string]any)
			if !isObject {
				continue
			}
			if id, present := property(subject, "id"); present && id != sub {
				return fmt.Errorf("JWT 'sub' claim (%s) does not match credentialSubject.id (%v)", sub, id)
			}
		}
	}
	if iss, ok := token.Issuer(); ok {
		if issuer, present := property(inner, "issuer"); present {
			if issuer != iss {
				return fmt.Errorf("JWT 'iss' claim (%s) does not match issuer (%v)", iss, issuer)
			}
		}
	}
	if err := validateIDClaim(token, inner); err != nil {
		return err
	}
	if nbf, ok := token.NotBefore(); ok {
		if err := validateDateClaim(jwt.NotBeforeKey, nbf, "issuanceDate", inner); err != nil {
			return err
		}
	}
	if exp, ok := token.Expiration(); ok {
		if err := validateDateClaim(jwt.ExpirationKey, exp, "expirationDate", inner); err != nil {
			return err
		}
	}
	return nil
}

// validateIDClaim checks that the JWT 'jti' claim does not conflict with the 'id' property of the inner object.
func validateIDClaim(token jwt.Token, inner map[string]any) error {
	jti, ok := token.JwtID()
	if !ok {
		return nil
	}
	if id, present := property(inner, "id"); present && id != jti {
		return fmt.Errorf("JWT 'jti' claim (%s) does not match id (%v)", jti, id)
	}
	return nil
}

// validateDateClaim checks that a JWT date claim and a date property of the inner object, if both present, denote
// the same second.
func validateDateClaim(claim string, claimValue time.Time, name string, inner map[string]any) error {
	value, present := property(inner, name)
	if !present {
		return nil
	}
	str, isString := value.(string)
	if !isString {
		return fmt.Errorf("%s must be a string", name)
	}
	date, err := time.Parse(time.RFC3339, str)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", name, err)
	}
	if date.Unix() != claimValue.Unix() {
		return fmt.Errorf("JWT '%s' claim (%s) does not match %s (%s)", claim, claimValue.UTC().Format(time.RFC3339), name, str)
	}
	return nil
}

// Validate checks the content of the presentation and the credentials it contains. It does not verify proofs or
// signatures. It checks that:
//   - the required properties are present: the VC context and the VerifiablePresentation type,
//   - for JWT presentations, the JWT claims don't conflict with the properties of the 'vp' claim:
//     'iss' with holder and 'jti' with id,
//   - the presentation is valid at the current time, or the time given with WithValidAt: the 'nbf' and 'exp' claims of
//     a JWT presentation, and the 'created' and 'expires' dates of its embedded proofs (the 'proof' property, e.g.
//     Data Integrity / Linked Data proofs). Proofs are not verified.
//   - each credential is valid according to VerifiableCredential.Validate, with the same options.
//
// Properties and claims that are null are treated as absent.
//
// Use WithValidAt(time.Now(), skew) when validating data from another party, to allow for clock differences.
func (vp VerifiablePresentation) Validate(opts ...ValidationOption) error {
	options := newValidationOptions(opts)
	if err := vp.validate(options); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPresentation, err)
	}
	for i, credential := range vp.VerifiableCredential {
		if err := credential.validate(options); err != nil {
			err = fmt.Errorf("%w: %w", ErrInvalidCredential, err)
			return fmt.Errorf("%w: verifiableCredential[%d]: %w", ErrInvalidPresentation, i, err)
		}
	}
	return nil
}

func (vp VerifiablePresentation) validate(options validationOptions) error {
	if !vp.ContainsContext(VCContextV1URI()) {
		return fmt.Errorf("@context must contain %s", VCContextV1URI())
	}
	if !vp.IsType(VerifiablePresentationTypeV1URI()) {
		return fmt.Errorf("type must contain %s", VerifiablePresentationType)
	}
	proofs, err := vp.Proofs()
	if err != nil {
		return fmt.Errorf("invalid proof: %w", err)
	}
	if err := validateProofDates(proofs, options); err != nil {
		return err
	}
	if vp.token == nil {
		return nil
	}
	if nbf, ok := vp.token.NotBefore(); ok && options.validAt.Add(options.skew).Before(nbf) {
		return errors.New("not valid at the given time")
	}
	if exp, ok := vp.token.Expiration(); ok && options.validAt.Add(-options.skew).After(exp) {
		return errors.New("not valid at the given time")
	}
	var inner map[string]any
	if err := vp.token.Get("vp", &inner); err != nil {
		// no (object) 'vp' claim; nothing to compare
		return nil
	}
	if iss, ok := vp.token.Issuer(); ok {
		if holder, present := property(inner, "holder"); present {
			if holder != iss {
				return fmt.Errorf("JWT 'iss' claim (%s) does not match holder (%v)", iss, holder)
			}
		}
	}
	return validateIDClaim(vp.token, inner)
}

// asList returns the value as list: a JSON array as-is, any other value as a list with that single value.
func asList(value any) []any {
	if value == nil {
		return nil
	}
	if list, ok := value.([]any); ok {
		return list
	}
	return []any{value}
}
