package did

import (
	"encoding/json"
	"testing"
)

// FuzzParseDocument parses arbitrary DID documents and then uses them the way a resolver or validator would.
// Nothing may panic: DID documents are usually received from other parties.
func FuzzParseDocument(f *testing.F) {
	seeds := []string{
		`{"@context":["https://www.w3.org/ns/did/v1"],"id":"did:example:123","verificationMethod":[{"id":"did:example:123#key-1","type":"JsonWebKey2020","controller":"did:example:123","publicKeyJwk":{"kty":"EC","crv":"P-256","x":"38M1FDts7Oea7urmseiugGW7tWc3mLpJh6rKe7xINZ8","y":"nDQW6XZ7b_u2Sy9slofYLlG03sOEoug3I0aAPQ0exs4"}}],"authentication":["#key-1"],"assertionMethod":["did:example:123#key-1"]}`,
		`{"@context":["https://www.w3.org/ns/did/v1"],"id":"did:example:123","verificationMethod":[{"id":"#key-1","type":"Ed25519VerificationKey2018","controller":"did:example:123","publicKeyBase58":"B12NYF8RrR3h41TDCTJojY59usg3mbtbjnFs7Eud1Y6u"}],"authentication":["#key-1"]}`,
		// relationship with an empty reference
		`{"AuthentiCAtion":["#"]}`,
		// JsonWebKey2020 verification method without publicKeyJwk
		`{"AssertionMethod":[{"tYpe":"JsonWebKey2020"}]}`,
		`{"@context":["https://www.w3.org/ns/did/v1"],"id":"did:example:123","verificationMethod":[{"id":"did:example:123#0","type":"JsonWebKey2020","controller":"did:example:123"}],"assertionMethod":["#0"]}`,
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		document, err := ParseDocument(input)
		if err != nil {
			return
		}
		_ = W3CSpecValidator{}.Validate(*document)
		_, _ = json.Marshal(document)
		methods := append([]*VerificationMethod{}, document.VerificationMethod...)
		for _, relationships := range []VerificationRelationships{document.Authentication, document.AssertionMethod, document.KeyAgreement, document.CapabilityInvocation, document.CapabilityDelegation} {
			for _, relationship := range relationships {
				_ = relationship.ID.String()
				methods = append(methods, relationship.VerificationMethod)
			}
		}
		for _, method := range methods {
			_, _ = method.JWK()
			_, _ = method.PublicKey()
		}
	})
}
