package sigv4

import "testing"

func TestOfficialAWSS3GetObjectVector(t *testing.T) {
	// 2013-05-24T00:00:00Z = 1369353600
	res, err := Sign(SignInput{
		Method:   "GET",
		Path:     "/test.txt",
		RawQuery: "",
		Host:     "examplebucket.s3.amazonaws.com",
		ExtraHeaders: []Header{
			{Name: "Range", Value: "bytes=0-9"},
		},
		PayloadHash: EmptyPayloadHash,
		EpochSecs:   1369353600,
		Creds: Credentials{
			AccessKey: "AKIAIOSFODNN7EXAMPLE",
			SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			Region:    "us-east-1",
			Service:   "s3",
		},
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if res.AmzDate != "20130524T000000Z" {
		t.Fatalf("unexpected AmzDate: %q", res.AmzDate)
	}
	wantAuth := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
		"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
		"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if res.Authorization != wantAuth {
		t.Fatalf("unexpected Authorization:\ngot:  %s\nwant: %s", res.Authorization, wantAuth)
	}
}

func TestOfficialAWSS3ListObjectsVectorAndQueryNormalization(t *testing.T) {
	res, err := Sign(SignInput{
		Method:      "GET",
		Path:        "/",
		RawQuery:    "prefix=J&max-keys=2",
		Host:        "examplebucket.s3.amazonaws.com",
		PayloadHash: EmptyPayloadHash,
		EpochSecs:   1369353600,
		Creds: Credentials{
			AccessKey: "AKIAIOSFODNN7EXAMPLE",
			SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
			Region:    "us-east-1",
			Service:   "s3",
		},
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	wantAuth := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, " +
		"SignedHeaders=host;x-amz-content-sha256;x-amz-date, " +
		"Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
	if res.Authorization != wantAuth {
		t.Fatalf("unexpected Authorization:\ngot:  %s\nwant: %s", res.Authorization, wantAuth)
	}

	if q1 := buildCanonicalQuery("b=2&a=1&prefix=logs/foo&lifecycle"); q1 != "a=1&b=2&lifecycle=&prefix=logs%2Ffoo" {
		t.Fatalf("unexpected q1: %q", q1)
	}
	q2 := buildCanonicalQuery("prefix=logs%2fbar")
	q3 := buildCanonicalQuery("prefix=logs%2Fbar")
	if q2 != "prefix=logs%2Fbar" || q2 != q3 {
		t.Fatalf("unexpected percent case normalization: q2=%q q3=%q", q2, q3)
	}
	if h := HashPayloadHex(nil); h != EmptyPayloadHash {
		t.Fatalf("empty payload hash mismatch: %q", h)
	}
}

func TestCanonicalHeadersDeduplicateAndCollapseWhitespace(t *testing.T) {
	ch, sh := buildCanonicalHeaders("s3.example.com", "20130524T000000Z", EmptyPayloadHash, []Header{
		{Name: "X-Custom", Value: "  foo   \t bar  "},
		{Name: "x-custom", Value: " baz "},
	})

	wantSH := "host;x-amz-content-sha256;x-amz-date;x-custom"
	if sh != wantSH {
		t.Fatalf("unexpected signed headers: got %q want %q", sh, wantSH)
	}
	wantCH := "host:s3.example.com\n" +
		"x-amz-content-sha256:" + EmptyPayloadHash + "\n" +
		"x-amz-date:20130524T000000Z\n" +
		"x-custom:foo bar,baz\n"
	if ch != wantCH {
		t.Fatalf("unexpected canonical headers:\ngot:\n%s\nwant:\n%s", ch, wantCH)
	}
}
