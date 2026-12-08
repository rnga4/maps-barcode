package main

import (
	"strings"
	"testing"
)

func TestGenerateShortCode(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		code, err := generateShortCode()
		if err != nil {
			t.Fatalf("generateShortCode error: %v", err)
		}
		if !validShortCode(code) {
			t.Fatalf("generateShortCode(%q) tidak valid", code)
		}
		if seen[code] {
			t.Fatalf("generateShortCode menghasilkan duplikat: %q", code)
		}
		seen[code] = true
	}
}

func TestValidShortCode(t *testing.T) {
	valid := []string{"a", "barber-shop", "toko-budi-2", "123", strings.Repeat("a", 64)}
	invalid := []string{
		"", "-awal", "akhir-", "dua--strip", "Ada-Huruf", "apa aja",
		"a/b", "a.b", "a_b", "a?b", "kode#1", "émoji",
		"r", "qr", "avatar", "api", strings.Repeat("a", 65),
	}

	for _, code := range valid {
		if !validShortCode(code) {
			t.Errorf("validShortCode(%q) = false, ingin true", code)
		}
	}
	for _, code := range invalid {
		if validShortCode(code) {
			t.Errorf("validShortCode(%q) = true, ingin false", code)
		}
	}
}
