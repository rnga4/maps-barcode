package main

import (
	"strings"
	"testing"
)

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
