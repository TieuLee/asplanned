package main

import "testing"

func TestParseRoleARN(t *testing.T) {
	p, a, err := parseRoleARN("arn:aws:iam::111122223333:role/apply")
	if err != nil || p != "aws" || a != "111122223333" {
		t.Errorf("got %q %q %v", p, a, err)
	}
	for _, bad := range []string{"", "arn:aws:iam::111122223333:user/x", "arn:aws:s3:::bucket"} {
		if _, _, err := parseRoleARN(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}
